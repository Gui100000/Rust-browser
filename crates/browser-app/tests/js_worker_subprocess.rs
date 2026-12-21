//! End-to-end integration tests for process-isolated `SubprocessJsRuntime` backed by
//! `browser-app --js-worker` and parity with the hardened in-process `BoaJsRuntime` fallback.

#![cfg(feature = "js")]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use web_engine::{
    BoaJsRuntime, DomMutation, EngineError, InMemoryMutationJournal, JsExecutionLimits,
    JsPageContext, JsRuntime, MutationJournal, NodeId, PureRustWebEngine, SubprocessJsRuntime,
    WebEngineBackend,
};

fn browser_app_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_browser-app"))
}

fn spawn_subprocess_runtime(limits: JsExecutionLimits) -> SubprocessJsRuntime {
    SubprocessJsRuntime::with_worker_command(browser_app_bin(), ["--js-worker"], limits)
}

#[test]
fn subprocess_worker_survives_exponential_memory_allocation_and_respawns_cleanly() {
    let limits = JsExecutionLimits {
        loop_iteration_limit: 1_000_000_000,
        max_heap_bytes: JsExecutionLimits::DEFAULT_MAX_HEAP_BYTES,
        execution_timeout_ms: 350,
        ..JsExecutionLimits::default()
    };
    let mut rt = spawn_subprocess_runtime(limits);
    let ctx = JsPageContext::default();

    assert_eq!(rt.eval("1 + 1", &ctx).unwrap(), "2");
    let first_pid = rt.active_worker_pid().expect("worker should be running");

    // Exponential string growth to 256 KiB followed by unbounded retention triggers the Linux
    // `/proc/<pid>/status` RSS watchdog (64 MiB default, giving headroom above the debug
    // `--all-features` binary's ~32 MiB baseline RSS) or the wall-clock/OOM kill path on non-Linux
    // hosts (Windows/macOS), reliably terminating and respawning the worker process without
    // exhausting CI runner RAM.
    let err = rt
        .eval(
            r#"let s = "a"; for (let i = 0; i < 18; i++) s += s; let chunks = []; while (true) { chunks.push(s + chunks.length); }"#,
            &ctx,
        )
        .unwrap_err();
    assert!(
        matches!(err, EngineError::ScriptError(_)),
        "expected ScriptError on memory exhaustion, got {err:?}"
    );

    // Host process is alive and subsequent evaluation lazily respawns a clean worker process.
    assert_eq!(rt.eval("1 + 1", &ctx).unwrap(), "2");
    let second_pid = rt
        .active_worker_pid()
        .expect("worker should have respawned");
    assert_ne!(
        first_pid, second_pid,
        "worker PID must change after crash/OOM/timeout respawn"
    );
}

#[test]
fn subprocess_worker_enforces_wall_clock_timeout_and_non_blocking_drop() {
    let limits = JsExecutionLimits {
        loop_iteration_limit: 1_000_000_000,
        execution_timeout_ms: 350,
        ..JsExecutionLimits::default()
    };
    let mut rt = spawn_subprocess_runtime(limits);
    let ctx = JsPageContext::default();

    // Warm up the worker first so the timeout measurement below excludes cold process
    // startup latency (notably higher on macOS/Windows debug builds under CI load).
    assert_eq!(rt.eval("1 + 1", &ctx).unwrap(), "2");
    let first_pid = rt.active_worker_pid().expect("worker should be running");

    let start = Instant::now();
    let err = rt
        .eval("let acc = 0; while (true) { acc += 1; } acc", &ctx)
        .unwrap_err();
    let elapsed = start.elapsed();

    assert!(
        matches!(err, EngineError::ScriptError(_)),
        "expected ScriptError on timeout, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout should abort promptly, took {elapsed:?}"
    );

    // Lazy respawn succeeds cleanly after timeout kill.
    assert_eq!(rt.eval("21 * 2", &ctx).unwrap(), "42");
    let second_pid = rt
        .active_worker_pid()
        .expect("worker should have respawned");
    assert_ne!(
        first_pid, second_pid,
        "worker PID must change after timeout kill and respawn"
    );

    let drop_start = Instant::now();
    drop(rt);
    assert!(
        drop_start.elapsed() < Duration::from_secs(3),
        "Drop must not hang"
    );
}

#[test]
fn subprocess_worker_enforces_mutation_count_and_byte_limits_with_zero_journal_commits() {
    let ctx = JsPageContext::default();
    let mut journal = InMemoryMutationJournal::new();

    let mut count_rt = spawn_subprocess_runtime(JsExecutionLimits {
        max_pending_mutations: 2,
        ..JsExecutionLimits::default()
    });
    let err = count_rt
        .eval_with_journal(
            "document.setText(1, 'a'); document.setText(2, 'b'); document.setText(3, 'c'); 'ok'",
            &ctx,
            &mut journal,
        )
        .unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
    assert!(
        journal.is_empty(),
        "mutation count breach must commit zero mutations"
    );

    let mut byte_rt = spawn_subprocess_runtime(JsExecutionLimits {
        max_pending_mutation_bytes: 64,
        ..JsExecutionLimits::default()
    });
    let err = byte_rt
        .eval_with_journal(
            "document.setAttribute(1, 'data-big', 'z'.repeat(128)); 'ok'",
            &ctx,
            &mut journal,
        )
        .unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
    assert!(
        journal.is_empty(),
        "mutation byte breach must commit zero mutations"
    );
}

#[test]
fn subprocess_and_boa_runtimes_match_on_persistent_realm_reset_and_engine_wiring() {
    let ctx = JsPageContext {
        url: "https://example.org/parity".to_owned(),
        title: "Parity".to_owned(),
        ..JsPageContext::default()
    };

    let run_suite = |rt: &mut dyn JsRuntime| {
        let mut journal = InMemoryMutationJournal::new();

        assert_eq!(rt.eval("globalThis.count = 40", &ctx).unwrap(), "40");
        assert_eq!(
            rt.eval(
                "function inc(v) { return globalThis.count + v; } inc(2)",
                &ctx
            )
            .unwrap(),
            "42"
        );
        assert_eq!(
            rt.eval("document.title + '@' + location.href", &ctx)
                .unwrap(),
            "Parity@https://example.org/parity"
        );

        let out = rt
            .eval_with_journal(
                "document.setText(5, String(globalThis.count)); document.setAttribute(5, 'data-ok', '1'); 'mutated'",
                &ctx,
                &mut journal,
            )
            .unwrap();
        assert_eq!(out, "mutated");
        assert_eq!(
            journal.drain(),
            vec![
                DomMutation::SetText {
                    node_id: NodeId(5),
                    text: "40".to_owned(),
                },
                DomMutation::SetAttribute {
                    node_id: NodeId(5),
                    name: "data-ok".to_owned(),
                    value: Some("1".to_owned()),
                },
            ]
        );

        // Failed eval_with_journal commits zero mutations.
        assert!(
            rt.eval_with_journal(
                "document.setText(5, 'nope'); throw new Error('rollback')",
                &ctx,
                &mut journal,
            )
            .is_err()
        );
        assert!(journal.is_empty());

        rt.reset();
        assert_eq!(
            rt.eval("typeof globalThis.count", &ctx).unwrap(),
            "undefined"
        );
    };

    let mut boa = BoaJsRuntime::new();
    run_suite(&mut boa);

    let mut subprocess = spawn_subprocess_runtime(JsExecutionLimits::default());
    run_suite(&mut subprocess);

    // Verify PureRustWebEngine::with_js_runtime works seamlessly with SubprocessJsRuntime.
    let mut engine = PureRustWebEngine::new().with_js_runtime(Box::new(subprocess));
    engine.load_html(
        "https://example.org/app",
        "<html><head><title>Isolated</title></head><body><p>Hello</p></body></html>",
    );
    let eval_out = engine
        .evaluate_script("document.title + ':' + (6 * 7)")
        .expect("PureRustWebEngine should evaluate via SubprocessJsRuntime");
    assert_eq!(eval_out, "Isolated:42");
}

#[test]
fn subprocess_idle_reset_and_static_load_html_are_lazy_until_evaluate_script() {
    use std::sync::{Arc, Mutex};

    struct SpyRuntime(Arc<Mutex<SubprocessJsRuntime>>);

    impl JsRuntime for SpyRuntime {
        fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError> {
            self.0.lock().unwrap().eval(script, page)
        }

        fn eval_with_journal(
            &mut self,
            script: &str,
            page: &JsPageContext,
            journal: &mut dyn MutationJournal,
        ) -> Result<String, EngineError> {
            self.0
                .lock()
                .unwrap()
                .eval_with_journal(script, page, journal)
        }

        fn reset(&mut self) {
            self.0.lock().unwrap().reset();
        }
    }

    let rt = Arc::new(Mutex::new(spawn_subprocess_runtime(
        JsExecutionLimits::default(),
    )));

    assert_eq!(rt.lock().unwrap().active_worker_pid(), None);
    rt.lock().unwrap().reset();
    assert_eq!(
        rt.lock().unwrap().active_worker_pid(),
        None,
        "reset() on an idle SubprocessJsRuntime must not spawn a child worker"
    );

    let mut engine =
        PureRustWebEngine::new().with_js_runtime(Box::new(SpyRuntime(Arc::clone(&rt))));
    engine.load_html(
        "https://example.org/static-page",
        "<html><head><title>StaticLazy</title></head><body><p>No scripts here</p></body></html>",
    );
    assert_eq!(
        rt.lock().unwrap().active_worker_pid(),
        None,
        "loading static HTML must leave active_worker_pid() as None until evaluate_script runs"
    );

    let result = engine
        .evaluate_script("globalThis.marker = 42; document.title + ':' + globalThis.marker")
        .expect("evaluate_script should lazily spawn the JS worker");
    assert_eq!(result, "StaticLazy:42");
    assert!(
        rt.lock().unwrap().active_worker_pid().is_some(),
        "worker PID should be active after first evaluate_script"
    );

    // Subsequent static navigation resets the active worker's JS realm cleanly.
    engine.load_html(
        "https://example.org/next-page",
        "<html><head><title>NextPage</title></head><body><p>Clean</p></body></html>",
    );
    let after_nav = engine
        .evaluate_script("typeof globalThis.marker + ':' + document.title")
        .expect("evaluate_script after reset should succeed");
    assert_eq!(after_nav, "undefined:NextPage");
}

#[test]
fn desktop_browser_app_wires_subprocess_js_runtime_and_preserves_across_clear_browsing_data() {
    use browser_app::{AppHostTarget, BrowserApp};
    use browser_core::{BrowserConfig, ClearBrowsingDataScope, ViewportSize};

    let viewport = ViewportSize::new(1440, 900, 1.0);
    let mut app = BrowserApp::new(AppHostTarget::Desktop, BrowserConfig::default(), viewport)
        .with_js_worker_executable(browser_app_bin());
    assert_eq!(
        app.js_worker_executable(),
        Some(browser_app_bin().as_path())
    );

    app.orchestrator_mut().engine_mut().load_html(
        "https://example.org/desktop",
        "<html><head><title>DesktopIsolated</title></head><body><p>Hello</p></body></html>",
    );
    let first = app
        .orchestrator_mut()
        .engine_mut()
        .evaluate_script("globalThis.sessionVar = 'secret'; document.title + ':' + (20 + 22)")
        .expect("desktop BrowserApp should evaluate JS via browser-app --js-worker");
    assert_eq!(first, "DesktopIsolated:42");

    // Rebuilding the web engine via clear_browsing_data must preserve SubprocessJsRuntime wiring.
    let _receipt = app.clear_browsing_data(ClearBrowsingDataScope::all());
    app.orchestrator_mut().engine_mut().load_html(
        "https://example.org/post-clear",
        "<html><head><title>PostClear</title></head><body><p>Clean</p></body></html>",
    );
    let second = app
        .orchestrator_mut()
        .engine_mut()
        .evaluate_script("typeof globalThis.sessionVar + ':' + document.title")
        .expect("desktop BrowserApp should still evaluate JS in isolated worker after clear_browsing_data");
    assert_eq!(second, "undefined:PostClear");

    // Verify with a non-executable sentinel file that Desktop actually wires SubprocessJsRuntime
    // (lazy on load_html, fails spawn on evaluate_script before and after clear_browsing_data),
    // whereas Android and iOS never attempt subprocess spawning and stay on in-process BoaJsRuntime.
    let sentinel_path = std::env::temp_dir().join(format!(
        "rust_browser_js_worker_sentinel_{}.txt",
        std::process::id()
    ));
    std::fs::write(&sentinel_path, b"not-an-executable").expect("sentinel file should be written");

    let mut desktop_sentinel =
        BrowserApp::new(AppHostTarget::Desktop, BrowserConfig::default(), viewport)
            .with_js_worker_executable(&sentinel_path);
    desktop_sentinel.orchestrator_mut().engine_mut().load_html(
        "https://example.org/sentinel",
        "<html><head><title>Sentinel</title></head><body></body></html>",
    );
    let desktop_err = desktop_sentinel
        .orchestrator_mut()
        .engine_mut()
        .evaluate_script("1 + 1")
        .expect_err("desktop with sentinel worker file must attempt subprocess spawn and fail");
    assert!(
        matches!(desktop_err, EngineError::ScriptError(_)),
        "expected ScriptError from failed worker spawn, got {desktop_err:?}"
    );

    let _ = desktop_sentinel.clear_browsing_data(ClearBrowsingDataScope::all());
    let after_clear_err = desktop_sentinel
        .orchestrator_mut()
        .engine_mut()
        .evaluate_script("1 + 1")
        .expect_err("clear_browsing_data must keep desktop SubprocessJsRuntime wiring");
    assert!(matches!(after_clear_err, EngineError::ScriptError(_)));

    for mobile_target in [AppHostTarget::Android, AppHostTarget::Ios] {
        let mut mobile_app = BrowserApp::new(mobile_target, BrowserConfig::default(), viewport)
            .with_js_worker_executable(&sentinel_path);
        let out = mobile_app
            .orchestrator_mut()
            .engine_mut()
            .evaluate_script("20 + 22")
            .expect(
                "mobile targets must never spawn subprocesses and must use in-process BoaJsRuntime",
            );
        assert_eq!(out, "42");
    }

    let _ = std::fs::remove_file(&sentinel_path);
}

#[test]
fn desktop_live_navigation_executes_load_time_scripts_in_subprocess_and_recovers_from_runaway_script()
 {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use browser_app::{AppHostTarget, BrowserApp};
    use browser_core::{BrowserConfig, ViewportSize};
    use web_engine::{
        DomNodeData, HttpFetcher, HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher,
    };

    let fetcher = Arc::new(
        InMemoryHttpFetcher::new()
            .with_html(
                "https://live-subproc.example/app",
                r#"<!doctype html>
<html>
<head>
  <title>Subprocess Live</title>
  <link rel="stylesheet" href="/style.css">
  <script src="/init.js"></script>
  <script>let acc = 0; while (true) { acc += 1; }</script>
  <script>document.setText(2, "Recovered In Subprocess");</script>
</head>
<body>
  <h1 id="status">Initial</h1>
</body>
</html>"#,
                BTreeMap::new(),
            )
            .with_response(
                "https://live-subproc.example/style.css",
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        "https://live-subproc.example/style.css".to_owned(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: b"#status { color: #336699; }".to_vec(),
                },
            )
            .with_response(
                "https://live-subproc.example/init.js",
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        "https://live-subproc.example/init.js".to_owned(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: b"globalThis.booted = true;".to_vec(),
                },
            ),
    );

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let mut app = BrowserApp::new(AppHostTarget::Desktop, BrowserConfig::default(), viewport)
        .with_js_worker_executable(browser_app_bin());
    app.with_http_fetcher(fetcher as Arc<dyn HttpFetcher>);

    app.open_tab("https://live-subproc.example/app")
        .expect("live navigation with runaway script must succeed without crashing host");

    // External stylesheet applied.
    let status_node = app
        .web_engine()
        .dom()
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("status")))
        .expect("status heading must exist");
    assert_eq!(
        status_node.computed_style.color,
        Some([0x33, 0x66, 0x99, 0xFF])
    );

    // Runaway script hit the subprocess watchdog and recorded a non-fatal diagnostic.
    let diags = app.web_engine().diagnostics();
    assert!(
        diags.iter().any(|d| d.feature == "inline-script[1]"),
        "expected non-fatal diagnostic for runaway script, got {diags:?}"
    );

    // Subsequent script respawned the subprocess worker cleanly and mutated the DOM.
    let graph = app.web_engine().extract_semantic_graph();
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.text == "Recovered In Subprocess"),
        "script after runaway watchdog recovery must still execute and update SemanticGraph"
    );
}
