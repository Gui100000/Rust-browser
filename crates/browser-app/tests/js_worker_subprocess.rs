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
