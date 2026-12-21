//! Integration and deterministic fuzz tests for the `web-engine` crate.

#[cfg(feature = "js")]
use web_engine::BoaJsRuntime;
#[cfg(feature = "adblock")]
use web_engine::{AdblockContentBlocker, ContentBlocker};
use web_engine::{
    AriaRole, CompatibilityAnalyzer, CompatibilitySeverity, DisabledJsRuntime, DomDocument,
    EngineError, EngineNavigationPolicy, JsExecutionLimits, JsPageContext, JsRuntime,
    LayoutViewport, NoopContentBlocker, PureRustWebEngine, TokenBudgetFilter, WebEngineBackend,
    WebFeatureCategory, compute_layout, compute_layout_with_scale, extract_semantic_graph_from_dom,
};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_html_fragment(&mut self, max_tokens: usize) -> String {
        const TOKENS: &[&str] = &[
            "<div>",
            "</div>",
            "<span>",
            "</span>",
            "<pre><code>",
            "</code></pre>",
            "<button style=\"width: 120px; height: 32px\">",
            "</button>",
            "<a href=\"https://example.org\">",
            "</a>",
            "<style>.x { display: -webkit-box; white-space: pre; /* unclosed }</style>",
            "<script>function ( { while(true){} document.write('x'); }</script>",
            "<input type=\"checkbox\" aria-label=\"ok\">",
            "<!-- comment",
            "-->",
            "<![CDATA[raw]]>",
            "   indented\tline\n",
            "&lt;escaped&gt;",
            "<embed src=\"x.swf\">",
            "<p style=\"display: none\">hidden</p>",
        ];
        let count = self.gen_range(max_tokens) + 1;
        let mut out = String::with_capacity(count * 24);
        for _ in 0..count {
            out.push_str(TOKENS[self.gen_range(TOKENS.len())]);
        }
        out
    }
}

#[test]
fn integration_pure_rust_engine_dom_semantic_diff_som_and_policy() {
    let mut engine = PureRustWebEngine::new()
        .with_navigation_policy(EngineNavigationPolicy::default())
        .with_content_blocker(Box::new(NoopContentBlocker));

    // SSRF & dangerous schemes are rejected before updating current_url.
    for blocked in [
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        assert!(matches!(
            engine.navigate(blocked),
            Err(EngineError::NavigationFailed { .. })
        ));
    }
    assert_eq!(engine.current_url(), "about:blank");

    let html_v1 = r#"<!doctype html>
    <html>
      <head>
        <title>Workspace Portal</title>
        <style>.legacy { display: -webkit-box; }</style>
      </head>
      <body>
        <nav><a href="https://docs.rs">Docs</a></nav>
        <main>
          <h1>Portal</h1>
          <button style="width: 150px; height: 40px;">Launch</button>
          <p style="display: none;">Invisible</p>
        </main>
      </body>
    </html>"#;

    engine.load_html("https://portal.example.org/", html_v1);
    assert!(engine.take_semantic_diff().is_none());

    let graph = engine.extract_semantic_graph();
    assert_eq!(graph.title, "Workspace Portal");
    assert_eq!(graph.navigation_links().len(), 1);
    assert!(graph.nodes.values().all(|n| n.text != "Invisible"));

    let filtered = graph.filtered_view(&TokenBudgetFilter {
        max_tokens: Some(128),
        interactive_only: true,
        allowed_roles: None,
        include_attributes: false,
    });
    assert!(filtered.nodes.values().any(|n| n.role == AriaRole::Button));
    assert!(filtered.nodes.values().all(|n| n.attributes.is_empty()));

    let som = engine.capture_set_of_mark(1280, 720);
    assert_eq!(som.items.len(), 2);
    assert!(
        engine
            .diagnostics()
            .iter()
            .any(|d| d.category == WebFeatureCategory::NonStandardCss
                && d.severity == CompatibilitySeverity::Warning)
    );

    let html_v2 = html_v1.replace("Launch", "Running");
    engine.load_html("https://portal.example.org/", &html_v2);
    let diff = engine
        .take_semantic_diff()
        .expect("second call should emit incremental diff");
    assert!(!diff.is_empty());
    assert!(diff.modified.iter().any(|n| n.text == "Running"));
}

#[test]
fn integration_disabled_js_runtime_and_limits_defaults() {
    let limits = JsExecutionLimits::default();
    assert!(limits.loop_iteration_limit > 0);
    assert!(limits.recursion_limit > 0);
    assert!(limits.max_script_bytes > 0);

    let mut rt = DisabledJsRuntime;
    let err = rt
        .eval("1 + 2", &JsPageContext::default())
        .expect_err("disabled JS runtime must return ScriptError");
    assert!(matches!(err, EngineError::ScriptError(_)));

    let mut engine = PureRustWebEngine::new().with_js_runtime(Box::new(DisabledJsRuntime));
    assert!(matches!(
        engine.evaluate_script("1 + 1"),
        Err(EngineError::ScriptError(_))
    ));
}

#[cfg(feature = "js")]
#[test]
fn feature_js_boa_runtime_evaluates_and_enforces_limits() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/dashboard",
        "<html><head><title>JS Integration</title></head><body></body></html>",
    );
    let out = engine
        .evaluate_script("document.title + ' | ' + location.href + ' | ' + (20 + 22)")
        .expect("boa_engine should evaluate valid ECMAScript");
    assert_eq!(
        out,
        "JS Integration | https://app.example.org/dashboard | 42"
    );

    let mut tight = BoaJsRuntime::with_limits(JsExecutionLimits {
        loop_iteration_limit: 16,
        recursion_limit: 16,
        stack_size_limit: 256,
        backtrace_limit: 8,
        max_script_bytes: 128,
        ..JsExecutionLimits::default()
    });
    let ctx = JsPageContext {
        url: "https://app.example.org".to_owned(),
        title: "Tight".to_owned(),
        ..JsPageContext::default()
    };
    assert!(matches!(
        tight.eval("while (true) {}", &ctx),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        tight.eval("(function f(n){ return f(n+1); })(0)", &ctx),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        tight.eval(&"a".repeat(200), &ctx),
        Err(EngineError::ScriptError(_))
    ));
}

#[cfg(feature = "js")]
#[test]
fn integration_persistent_js_worker_state_mutations_recovery_and_navigation_reset() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/stateful",
        "<html><head><title>Stateful</title></head><body><button id=\"status\">Idle</button></body></html>",
    );
    let _ = engine.sync_mutations();

    let btn_id = engine
        .extract_semantic_graph()
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("status"))
        .expect("status button should exist")
        .id;

    // 1. State and closures persist across consecutive script evaluations.
    engine
        .evaluate_script(
            "globalThis.x = 41; globalThis.step = (() => { let c = 0; return () => ++c; })();",
        )
        .expect("initial script should succeed");
    assert_eq!(engine.evaluate_script("globalThis.x + 1").unwrap(), "42");
    assert_eq!(engine.evaluate_script("globalThis.step()").unwrap(), "1");
    assert_eq!(engine.evaluate_script("globalThis.step()").unwrap(), "2");

    // 2. Host DOM mutations work on the persistent realm and read persistent JS state.
    let mutate_script = format!(
        "document.setText({}, 'Step ' + globalThis.step()); document.setAttribute({}, 'data-x', String(globalThis.x + 1)); 'mutated'",
        btn_id.0, btn_id.0
    );
    assert_eq!(engine.evaluate_script(&mutate_script).unwrap(), "mutated");
    let diff = engine.sync_mutations();
    assert_ne!(diff.previous_root_hash, diff.current_root_hash);
    let modified_btn = diff
        .modified
        .iter()
        .find(|n| n.id == btn_id)
        .expect("mutated status button should appear in diff.modified");
    assert_eq!(modified_btn.text, "Step 3");
    let status_dom = engine
        .dom()
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            web_engine::DomNodeData::Element(el) if el.attr("id") == Some("status") => Some(el),
            _ => None,
        })
        .expect("status element should exist in DOM");
    assert_eq!(status_dom.attr("data-x"), Some("42"));

    // 3. Adversarial loop / recursion errors do not poison the worker thread.
    assert!(matches!(
        engine.evaluate_script("while (true) {}"),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        engine.evaluate_script("(function r(n) { return r(n + 1); })(0)"),
        Err(EngineError::ScriptError(_))
    ));
    assert_eq!(engine.evaluate_script("globalThis.step()").unwrap(), "4");

    // 4. Navigating resets the realm completely.
    engine
        .navigate("https://app.example.org/next")
        .expect("navigation should succeed");
    assert_eq!(
        engine.evaluate_script("typeof globalThis.x").unwrap(),
        "undefined"
    );
    assert_eq!(
        engine.evaluate_script("typeof globalThis.step").unwrap(),
        "undefined"
    );
}

#[cfg(feature = "layout")]
#[test]
fn feature_layout_taffy_computes_flexbox_and_handles_deep_nesting() {
    let html = r#"<html><body>
        <div style="display: flex; flex-direction: row; padding: 8px;">
            <button style="width: 100px; height: 40px;">First</button>
            <button style="width: 120px; height: 40px;">Second</button>
        </div>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);

    let buttons: Vec<_> = doc
        .nodes
        .iter()
        .filter(
            |n| matches!(&n.data, web_engine::DomNodeData::Element(el) if el.tag_name == "button"),
        )
        .collect();
    assert_eq!(buttons.len(), 2);
    let b1 = bounds
        .get(&buttons[0].id)
        .expect("first button should have bounds");
    let b2 = bounds
        .get(&buttons[1].id)
        .expect("second button should have bounds");
    assert!((b1.width - 100.0).abs() < 0.01);
    assert!((b2.width - 120.0).abs() < 0.01);
    assert!(
        b2.x > b1.x,
        "row flexbox should place second button to the right of first"
    );
}

#[cfg(feature = "adblock")]
#[test]
fn feature_adblock_blocks_trackers_and_gates_engine_navigation() {
    let blocker = AdblockContentBlocker::from_filter_list(
        "||ads.example.com^\n||tracker.example.net/pixel.js\n@@||allowed.ads.example.com^\n",
    );
    assert!(
        blocker
            .check_request(
                "https://ads.example.com/banner.js",
                "https://news.example.org",
                "script"
            )
            .blocked
    );
    assert!(
        !blocker
            .check_request(
                "https://allowed.ads.example.com/ok.js",
                "https://news.example.org",
                "script"
            )
            .blocked
    );
    assert!(
        blocker
            .check_request("not-a-valid-url", "https://news.example.org", "document")
            .blocked
    );

    let mut engine = PureRustWebEngine::new().with_content_blocker(Box::new(blocker));
    assert!(matches!(
        engine.navigate("https://ads.example.com/landing"),
        Err(EngineError::NavigationFailed { .. })
    ));
    engine
        .navigate("https://news.example.org/article")
        .expect("non-blocked URL should navigate");
    assert_eq!(engine.current_url(), "https://news.example.org/article");
}

#[test]
fn fuzz_dom_document_layout_semantic_and_diagnostics_no_panics() {
    let mut rng = SplitMix64::new(0xD0A1_F022_0000_0001);
    for _ in 0..120 {
        let html = rng.gen_html_fragment(32);
        let doc = DomDocument::parse_html(&html);
        let bounds = compute_layout(&doc, 1024, 768);
        let graph = extract_semantic_graph_from_dom("https://fuzz.example.org/", &doc, &bounds);
        let _ = graph.merkle_root_hash();
        let _ = CompatibilityAnalyzer::analyze_document(&doc);
    }
}

#[cfg(feature = "js")]
#[test]
fn fuzz_boa_js_runtime_adversarial_scripts_no_panics() {
    let mut rng = SplitMix64::new(0xB0A0_F022_0000_0002);
    let mut rt = BoaJsRuntime::with_limits(JsExecutionLimits {
        loop_iteration_limit: 250,
        recursion_limit: 24,
        stack_size_limit: 256,
        backtrace_limit: 8,
        max_script_bytes: 256,
        ..JsExecutionLimits::default()
    });
    let fragments = [
        "1 + 2",
        "while(true){}",
        "for(;;){}",
        "function(",
        "throw new Error('x')",
        "({toString(){while(true){}}})",
        "document.title",
        "location.href",
        "((f)=>f(f))((f)=>f(f))",
        "try { JSON.parse('{') } catch (e) { e.message }",
        "Array(50).fill(1).join(',')",
        "`${1+1}`",
    ];
    let ctx = JsPageContext {
        url: "https://fuzz.example.org/?q=\"'\\\n".to_owned(),
        title: "Fuzz <script>".to_owned(),
        ..JsPageContext::default()
    };

    for _ in 0..64 {
        let parts = rng.gen_range(3) + 1;
        let mut script = String::new();
        for _ in 0..parts {
            script.push_str(fragments[rng.gen_range(fragments.len())]);
            script.push(';');
        }
        let _ = rt.eval(&script, &ctx);
    }
}

#[test]
fn integration_canonical_aria_ir_compact_projection_adblock_toggle_and_wasm_contract() {
    use web_engine::{AriaLive, AriaStates, BoundingBox, MockWebEngine, NodeId, SemanticNode};

    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/checkout",
        r#"<html><head><title>Checkout</title></head><body>
            <header>Store</header>
            <main>
                <h1>Payment</h1>
                <div role="alert">Card number required</div>
                <input type="checkbox" checked="checked" aria-label="Save card" />
                <button style="width: 120px; height: 40px;">Pay</button>
            </main>
        </body></html>"#,
    );

    let first_diff = engine.sync_mutations();
    assert!(!first_diff.added.is_empty());
    assert!(engine.sync_mutations().is_empty());

    let graph = engine.extract_semantic_graph();
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Alert && n.aria_states().live == AriaLive::Assertive)
    );
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::CheckBox && n.aria_states().checked == Some(true))
    );

    let compact = graph.project_compact(96);
    assert!(compact.estimated_tokens() <= 96);

    // Wasm validation and execution contract (executes under `wasmi`, degrades to stub without it)
    assert!(matches!(
        engine.execute_wasm(b"bad"),
        Err(EngineError::WasmError(_))
    ));
    let wasm_res = engine
        .execute_wasm(b"\0asm\x01\x00\x00\x00")
        .expect("valid wasm magic header should return structured result");
    assert_eq!(wasm_res.executed, cfg!(feature = "wasmi"));
    assert_eq!(wasm_res.module_size_bytes, 8);
    if !cfg!(feature = "wasmi") {
        assert!(engine.diagnostics().iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
        }));
    }

    // Adblock toggle and viewport-clipped Set-of-Mark on MockWebEngine
    let mut mock = MockWebEngine::new()
        .with_adblock(true)
        .with_adblock_rules(vec!["tracker.example.com".to_owned()]);
    assert!(mock.adblock_enabled());
    assert!(matches!(
        mock.navigate("https://tracker.example.com/pixel"),
        Err(EngineError::RequestBlocked { .. })
    ));
    mock.set_adblock_enabled(false);
    assert!(!mock.adblock_enabled());
    mock.navigate("https://tracker.example.com/pixel")
        .expect("disabled adblock should allow navigation");

    let mut clipped_graph = mock.extract_semantic_graph();
    clipped_graph.upsert_node(
        SemanticNode::new(NodeId(99), AriaRole::Tab, "Billing")
            .with_bounds(BoundingBox {
                x: -10.0,
                y: 10.0,
                width: 80.0,
                height: 30.0,
            })
            .with_aria_states(&AriaStates {
                selected: Some(true),
                ..AriaStates::default()
            }),
    );
    mock.set_graph(clipped_graph);
    let som = mock.capture_set_of_mark(640, 480);
    let tab_mark = som
        .items
        .iter()
        .find(|i| i.node_id == NodeId(99))
        .expect("partially visible Tab should be marked");
    assert_eq!(tab_mark.bounds.x, 0.0);
    assert_eq!(tab_mark.bounds.width, 70.0);
}

#[test]
fn integration_volatility_filter_stable_node_ids_and_mutation_journal_sync() {
    use web_engine::{DomMutation, MockWebEngine, NodeId, SemanticNode};

    // 1. PureRustWebEngine preserves stable NodeIds on same-URL HTML reload and filters volatile timers.
    let mut engine = PureRustWebEngine::new();
    let html_tick_1 = r#"<html><head><title>Dashboard</title></head><body>
        <main>
            <div role="timer">10:00:01</div>
            <div aria-live="polite">Online: 12</div>
            <canvas id="sparkline"></canvas>
            <ul>
                <li id="row-1">Order #1</li>
                <li data-testid="row-2">Order #2</li>
            </ul>
            <button id="refresh" data-timestamp="1001" nonce="n1">Refresh</button>
        </main>
    </body></html>"#;

    engine.load_html("https://dash.example.org/", html_tick_1);
    let g1 = engine.extract_semantic_graph();
    let _ = engine.sync_mutations();

    let row1_id = g1
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("row-1"))
        .expect("row-1 should exist")
        .id;
    let row2_id = g1
        .nodes
        .values()
        .find(|n| n.attributes.get("data-testid").map(String::as_str) == Some("row-2"))
        .expect("row-2 should exist")
        .id;

    // Reload same URL with ticking timer & polite live region -> stability_root_hash stays identical.
    let html_tick_2 = html_tick_1
        .replace("10:00:01", "10:00:02")
        .replace("Online: 12", "Online: 15")
        .replace("1001", "1002")
        .replace("n1", "n2");
    engine.load_html("https://dash.example.org/", &html_tick_2);
    let g2 = engine.extract_semantic_graph();

    assert_ne!(g1.merkle_root_hash(), g2.merkle_root_hash());
    assert_eq!(g1.stability_root_hash(), g2.stability_root_hash());
    assert_eq!(
        g2.nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some("row-1"))
            .unwrap()
            .id,
        row1_id
    );
    assert_eq!(
        g2.nodes
            .values()
            .find(|n| n.attributes.get("data-testid").map(String::as_str) == Some("row-2"))
            .unwrap()
            .id,
        row2_id
    );

    // 2. MutationJournal playback on MockWebEngine emits accurate incremental diffs.
    let mut mock = MockWebEngine::new();
    mock.navigate("https://dash.example.org/").expect("nav");
    let _ = mock.sync_mutations();

    mock.queue_script_mutations(vec![
        DomMutation::InsertNode {
            parent_id: Some(NodeId(1)),
            index: None,
            node: SemanticNode::new(NodeId(50), AriaRole::Status, "Synced"),
        },
        DomMutation::SetText {
            node_id: NodeId(2),
            text: "Done".to_owned(),
        },
    ]);
    mock.evaluate_script("syncUi()").expect("mock script");
    let diff = mock.sync_mutations();
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].id, NodeId(50));
    assert!(
        diff.modified
            .iter()
            .any(|n| n.id == NodeId(2) && n.text == "Done")
    );
    assert!(
        diff.modified
            .iter()
            .any(|n| n.id == NodeId(1) && n.children.contains(&NodeId(50)))
    );
}

#[test]
fn integration_web_engine_scale_metrics_and_200_percent_zoom() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://docs.rust-browser.dev/guide",
        r#"<html><head><title>Guide</title></head><body>
            <h1>Cross-Device Architecture</h1>
            <p>Modern desktop browser shells decouple rendering pipelines from host window chrome so that high-DPI scaling and 200 percent accessibility text zoom never clip navigation controls or distort page layout.</p>
            <button>Submit Feedback</button>
        </body></html>"#,
    );

    let base_som = engine.capture_set_of_mark(1280, 800);
    assert_eq!(base_som.items.len(), 1);
    let base_btn = base_som.items[0].bounds;

    engine.set_viewport_metrics(1280, 800, 2.0, 2.0);
    assert_eq!(
        engine.viewport_metrics(),
        LayoutViewport::new(1280, 800, 2.0, 2.0)
    );
    let zoomed_som = engine.capture_set_of_mark(1280, 800);
    assert_eq!(zoomed_som.items.len(), 1);
    let zoomed_btn = zoomed_som.items[0].bounds;
    assert!(zoomed_btn.height > base_btn.height);
    assert!(zoomed_btn.width > base_btn.width);

    // Coordinates are snapped to the 2.0x pixel grid.
    for val in [
        zoomed_btn.x,
        zoomed_btn.y,
        zoomed_btn.width,
        zoomed_btn.height,
    ] {
        let scaled = val * 2.0;
        assert!((scaled - scaled.round()).abs() < 1e-4);
    }
}

#[test]
fn fuzz_compute_layout_with_scale_handles_arbitrary_dom_and_extreme_scales() {
    let mut rng = SplitMix64::new(0x5CA1_E002_2026_0002);
    let edge_scales = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -5.0,
        0.0,
        0.5,
        1.0,
        2.0,
        3.0,
        12.0,
    ];

    for _ in 0..100 {
        let html = rng.gen_html_fragment(24);
        let doc = DomDocument::parse_html(&html);
        let width = rng.gen_range(1600) as u32;
        let height = rng.gen_range(1200) as u32;
        let scale_factor = edge_scales[rng.gen_range(edge_scales.len())];
        let font_scale = edge_scales[rng.gen_range(edge_scales.len())];

        let vp = LayoutViewport {
            width,
            height,
            scale_factor,
            font_scale,
        };
        let bounds = compute_layout_with_scale(&doc, vp);
        for bbox in bounds.values() {
            assert!(bbox.x.is_finite());
            assert!(bbox.y.is_finite());
            assert!(bbox.width.is_finite() && bbox.width >= 0.0);
            assert!(bbox.height.is_finite() && bbox.height >= 0.0);
        }
    }
}

#[test]
fn integration_pluggable_wasm_runtime_component_model_and_limits() {
    use web_engine::{
        WasmBinaryKind, WasmExecutionLimits, WasmExecutionReport, WasmRuntime, WasmRuntimeKind,
        detect_wasm_binary_kind,
    };

    // Default runtime (`WasmiRuntime` with `wasmi` feature, `ValidatingWasmRuntime` without)
    // handles WASI Preview 2 Component Model binaries gracefully.
    let mut engine = PureRustWebEngine::new();
    let expected_default_kind = if cfg!(feature = "wasmi") {
        WasmRuntimeKind::PureRustInterpreter
    } else {
        WasmRuntimeKind::ValidatingStub
    };
    assert_eq!(engine.wasm_runtime_kind(), expected_default_kind);

    let component_bytes = b"\0asm\x0d\x00\x01\x00";
    assert_eq!(
        detect_wasm_binary_kind(component_bytes).expect("component preamble should parse"),
        WasmBinaryKind::ComponentModel
    );
    let comp_res = engine
        .execute_wasm(component_bytes)
        .expect("component model binary should degrade gracefully");
    assert!(!comp_res.executed);
    assert_eq!(comp_res.module_size_bytes, component_bytes.len());
    assert!(engine.diagnostics().iter().any(|d| {
        d.category == WebFeatureCategory::WebAssembly
            && d.severity == CompatibilitySeverity::Unsupported
            && d.feature == "WebAssembly.ComponentModel"
    }));

    // Oversized module rejection via set_wasm_limits.
    engine.set_wasm_limits(WasmExecutionLimits::default().with_max_module_bytes(16));
    let mut oversized = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
    oversized.resize(64, 0);
    assert!(matches!(
        engine.execute_wasm(&oversized),
        Err(EngineError::WasmError(_))
    ));

    // Custom PureRustInterpreter injection through PureRustWebEngine::with_wasm_runtime.
    struct StubInterpreter;

    impl WasmRuntime for StubInterpreter {
        fn runtime_kind(&self) -> WasmRuntimeKind {
            WasmRuntimeKind::PureRustInterpreter
        }

        fn execute_module(
            &self,
            wasm_bytes: &[u8],
            limits: &WasmExecutionLimits,
        ) -> Result<WasmExecutionReport, EngineError> {
            if wasm_bytes.len() > limits.max_module_bytes {
                return Err(EngineError::WasmError("oversized".to_owned()));
            }
            let kind = detect_wasm_binary_kind(wasm_bytes)?;
            Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: Some("ok:core".to_owned()),
                diagnostics: Vec::new(),
            })
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Box<dyn WasmRuntime>>();

    let mut custom_engine = PureRustWebEngine::new()
        .with_wasm_runtime(Box::new(StubInterpreter))
        .with_wasm_limits(WasmExecutionLimits::default());
    assert_eq!(
        custom_engine.wasm_runtime_kind(),
        WasmRuntimeKind::PureRustInterpreter
    );
    let custom_res = custom_engine
        .execute_wasm(b"\0asm\x01\x00\x00\x00")
        .expect("custom interpreter runtime should execute");
    assert!(custom_res.executed);
    assert_eq!(custom_res.output.as_deref(), Some("ok:core"));
    assert!(custom_res.diagnostic.is_none());
}

#[cfg(feature = "wasmi")]
#[test]
fn integration_wasmi_runtime_executes_core_wasm_and_enforces_limits() {
    use web_engine::{WasmExecutionLimits, WasmRuntimeKind, WasmiRuntime};

    let mut engine = PureRustWebEngine::new();
    assert_eq!(
        engine.wasm_runtime_kind(),
        WasmRuntimeKind::PureRustInterpreter
    );

    // Core Wasm module exporting `main() -> i32` returning 20 + 22 = 42.
    let add_42_wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, 0x0a,
        0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
    ];
    let exec_res = engine
        .execute_wasm(add_42_wasm)
        .expect("WasmiRuntime should execute Core Wasm module");
    assert!(exec_res.executed);
    assert_eq!(exec_res.module_size_bytes, add_42_wasm.len());
    assert_eq!(exec_res.output.as_deref(), Some("42"));
    assert!(exec_res.diagnostic.is_none());

    // Infinite loop traps deterministically on fuel exhaustion.
    let loop_wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, 0x0a, 0x09,
        0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
    ];
    engine.set_wasm_limits(WasmExecutionLimits::default().with_max_fuel(500));
    assert!(matches!(
        engine.execute_wasm(loop_wasm),
        Err(EngineError::WasmError(_))
    ));

    // Explicit WasmiRuntime injection also degrades gracefully on WASI Preview 2 Component Model.
    let mut explicit = PureRustWebEngine::new().with_wasm_runtime(Box::new(WasmiRuntime::new()));
    let comp_res = explicit
        .execute_wasm(b"\0asm\x0d\x00\x01\x00")
        .expect("component model binary should degrade gracefully");
    assert!(!comp_res.executed);
    assert!(explicit.diagnostics().iter().any(|d| {
        d.category == WebFeatureCategory::WebAssembly
            && d.severity == CompatibilitySeverity::Unsupported
            && d.feature == "WebAssembly.ComponentModel"
    }));
}
