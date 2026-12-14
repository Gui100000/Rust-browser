//! Integration tests for runtime-agnostic `AsyncWebEngineBackend`, `WebEngineFactory`,
//! `AsyncMockWebEngine`, `SyncToAsyncEngine`, and `AsyncPureRustWebEngine`.

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use web_engine::{
    AsyncMockWebEngine, AsyncMockWebEngineFactory, AsyncPureRustWebEngine,
    AsyncPureRustWebEngineFactory, AsyncWebEngineBackend, BoxFuture, DomMutation, EngineError,
    NodeId, PureRustWebEngine, RenderMode, SyncToAsyncEngine, WebEngineFactory,
};

fn poll_noop<T>(mut fut: BoxFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected immediate future resolution under Waker::noop()"),
    }
}

#[test]
fn public_reexports_are_send_sync_and_dyn_compatible() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<AsyncMockWebEngine>();
    assert_send_sync::<AsyncMockWebEngineFactory>();
    assert_send_sync::<SyncToAsyncEngine<PureRustWebEngine>>();
    assert_send_sync::<AsyncPureRustWebEngine>();
    assert_send_sync::<AsyncPureRustWebEngineFactory>();
    assert_send_sync::<Arc<dyn AsyncWebEngineBackend>>();

    let engine: Arc<dyn AsyncWebEngineBackend> =
        Arc::new(AsyncMockWebEngineFactory::new().create_engine(42));
    poll_noop(engine.navigate("https://example.org/dyn")).expect("dyn navigate");
    assert_eq!(
        poll_noop(engine.current_url()).as_deref(),
        Some("https://example.org/dyn")
    );
    let som = poll_noop(engine.capture_set_of_mark());
    assert_eq!(som.items.len(), 1);
    assert!(poll_noop(engine.diagnostics()).is_empty());
}

#[test]
fn sixteen_concurrent_mock_tabs_maintain_independent_state_and_mutations() {
    const TABS: usize = 16;
    let factory = AsyncMockWebEngineFactory::new();
    let engines: Vec<AsyncMockWebEngine> = (0..TABS)
        .map(|i| factory.create_engine(i as u64))
        .collect();

    std::thread::scope(|scope| {
        for (i, engine) in engines.iter().enumerate() {
            scope.spawn(move || {
                let target = format!("https://tabs.example.org/{i}");
                poll_noop(engine.navigate(&target)).expect("navigate should succeed");
                let applied = poll_noop(engine.sync_mutations(&[DomMutation::SetText {
                    node_id: NodeId(2),
                    text: format!("Tab-{i} Button"),
                }]))
                .expect("sync_mutations should succeed");
                assert_eq!(applied, 1);

                let graph = poll_noop(engine.extract_semantic_graph());
                assert_eq!(graph.url, target);
                assert_eq!(graph.nodes[&NodeId(2)].text, format!("Tab-{i} Button"));

                let script_out = poll_noop(engine.evaluate_script(&format!("window.id = {i}")))
                    .expect("evaluate_script should succeed");
                assert_eq!(script_out, format!("mock_eval(window.id = {i})"));

                let frame = poll_noop(engine.render_viewport_png(RenderMode::CpuSoftware, true))
                    .expect("render_viewport_png should succeed");
                assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
                assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
                assert_eq!(frame.som_marker_count, 1);
            });
        }
    });

    for (i, engine) in engines.iter().enumerate() {
        let graph = poll_noop(engine.extract_semantic_graph());
        assert_eq!(graph.url, format!("https://tabs.example.org/{i}"));
        assert_eq!(graph.nodes[&NodeId(2)].text, format!("Tab-{i} Button"));
    }
}

#[test]
fn sixteen_concurrent_pure_rust_tabs_isolate_dom_graphs_and_js_realms() {
    const TABS: usize = 16;
    let factory = AsyncPureRustWebEngineFactory::new().with_viewport(800, 600);
    let engines: Vec<AsyncPureRustWebEngine> = (0..TABS)
        .map(|i| factory.create_engine(i as u64 + 1000))
        .collect();

    std::thread::scope(|scope| {
        for (i, engine) in engines.iter().enumerate() {
            scope.spawn(move || {
                let url = format!("https://isolated.example.org/page-{i}");
                engine.with_inner(|inner| {
                    inner.load_html(
                        &url,
                        &format!(
                            "<html><head><title>Tab {i}</title></head><body><button>Action {i}</button></body></html>"
                        ),
                    );
                });

                assert_eq!(
                    poll_noop(engine.current_url()).as_deref(),
                    Some(url.as_str())
                );
                let graph = poll_noop(engine.extract_semantic_graph());
                assert_eq!(graph.url, url);
                assert_eq!(graph.title, format!("Tab {i}"));

                let som = poll_noop(engine.capture_set_of_mark());
                assert_eq!(som.viewport_width, 800);
                assert_eq!(som.viewport_height, 600);
                assert_eq!(som.items.len(), 1);
                assert_eq!(som.items[0].label, format!("Action {i}"));

                #[cfg(feature = "js")]
                {
                    let val = poll_noop(engine.evaluate_script(&format!(
                        "globalThis.secret = 'tab-{i}'; document.title + '|' + globalThis.secret"
                    )))
                    .expect("JS evaluation should succeed");
                    assert_eq!(val, format!("Tab {i}|tab-{i}"));
                }

                #[cfg(not(feature = "js"))]
                {
                    assert!(matches!(
                        poll_noop(engine.evaluate_script("1 + 1")),
                        Err(EngineError::ScriptError(_))
                    ));
                }

                // SSRF protection remains enforced per-tab without mutating the tab URL.
                assert!(matches!(
                    poll_noop(engine.navigate("http://127.0.0.1/admin")),
                    Err(EngineError::NavigationFailed { .. })
                ));
                assert_eq!(
                    poll_noop(engine.current_url()).as_deref(),
                    Some(url.as_str())
                );

                let frame = poll_noop(engine.render_viewport_png(RenderMode::GpuVello, true))
                    .expect("render_viewport_png should fall back cleanly to CPU software");
                assert_eq!(frame.width, 800);
                assert_eq!(frame.height, 600);
                assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
                assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
                assert_eq!(frame.som_marker_count, 1);
            });
        }
    });

    // Confirm zero cross-tab leakage after all 16 threads finish.
    for (i, engine) in engines.iter().enumerate() {
        let graph = poll_noop(engine.extract_semantic_graph());
        assert_eq!(graph.title, format!("Tab {i}"));
        #[cfg(feature = "js")]
        assert_eq!(
            poll_noop(engine.evaluate_script("globalThis.secret")).expect("secret should persist"),
            format!("tab-{i}")
        );
    }
}
