use super::*;

#[test]
fn execution_limits_default_values_are_bounded() {
    let limits = JsExecutionLimits::default();
    assert!(limits.loop_iteration_limit > 0);
    assert!(limits.loop_iteration_limit < u64::MAX);
    assert!(limits.recursion_limit > 0);
    assert!(limits.stack_size_limit > 0);
    assert!(limits.backtrace_limit > 0);
    assert!(limits.max_script_bytes > 0);
    assert!(limits.execution_timeout_ms >= JsExecutionLimits::MIN_EXECUTION_TIMEOUT_MS);
    assert!(limits.execution_timeout_ms <= JsExecutionLimits::MAX_EXECUTION_TIMEOUT_MS);
    assert!(limits.max_heap_bytes >= JsExecutionLimits::MIN_MAX_HEAP_BYTES);
    assert!(limits.max_heap_bytes <= JsExecutionLimits::MAX_MAX_HEAP_BYTES);
    assert!(limits.max_pending_mutations >= JsExecutionLimits::MIN_MAX_PENDING_MUTATIONS);
    assert!(limits.max_pending_mutations <= JsExecutionLimits::MAX_MAX_PENDING_MUTATIONS);
    assert!(limits.max_pending_mutation_bytes >= JsExecutionLimits::MIN_MAX_PENDING_MUTATION_BYTES);
    assert!(limits.max_pending_mutation_bytes <= JsExecutionLimits::MAX_MAX_PENDING_MUTATION_BYTES);
    assert!(limits.max_output_bytes >= JsExecutionLimits::MIN_MAX_OUTPUT_BYTES);
    assert!(limits.max_output_bytes <= JsExecutionLimits::MAX_MAX_OUTPUT_BYTES);
}

#[test]
fn execution_limits_clamped_enforces_safe_ranges() {
    let zeroed = JsExecutionLimits {
        loop_iteration_limit: 0,
        recursion_limit: 0,
        stack_size_limit: 0,
        backtrace_limit: 0,
        max_script_bytes: 0,
        execution_timeout_ms: 0,
        max_heap_bytes: 0,
        max_pending_mutations: 0,
        max_pending_mutation_bytes: 0,
        max_output_bytes: 0,
    }
    .clamped();

    assert_eq!(zeroed.loop_iteration_limit, 1);
    assert_eq!(zeroed.recursion_limit, 1);
    assert_eq!(zeroed.stack_size_limit, 1);
    assert_eq!(zeroed.backtrace_limit, 1);
    assert_eq!(zeroed.max_script_bytes, 1);
    assert_eq!(
        zeroed.execution_timeout_ms,
        JsExecutionLimits::MIN_EXECUTION_TIMEOUT_MS
    );
    assert_eq!(zeroed.max_heap_bytes, JsExecutionLimits::MIN_MAX_HEAP_BYTES);
    assert_eq!(
        zeroed.max_pending_mutations,
        JsExecutionLimits::MIN_MAX_PENDING_MUTATIONS
    );
    assert_eq!(
        zeroed.max_pending_mutation_bytes,
        JsExecutionLimits::MIN_MAX_PENDING_MUTATION_BYTES
    );
    assert_eq!(
        zeroed.max_output_bytes,
        JsExecutionLimits::MIN_MAX_OUTPUT_BYTES
    );

    let huge = JsExecutionLimits {
        loop_iteration_limit: u64::MAX,
        recursion_limit: usize::MAX,
        stack_size_limit: usize::MAX,
        backtrace_limit: usize::MAX,
        max_script_bytes: usize::MAX,
        execution_timeout_ms: u64::MAX,
        max_heap_bytes: usize::MAX,
        max_pending_mutations: usize::MAX,
        max_pending_mutation_bytes: usize::MAX,
        max_output_bytes: usize::MAX,
    }
    .clamped();

    assert_eq!(
        huge.execution_timeout_ms,
        JsExecutionLimits::MAX_EXECUTION_TIMEOUT_MS
    );
    assert_eq!(huge.max_heap_bytes, JsExecutionLimits::MAX_MAX_HEAP_BYTES);
    assert_eq!(
        huge.max_pending_mutations,
        JsExecutionLimits::MAX_MAX_PENDING_MUTATIONS
    );
    assert_eq!(
        huge.max_pending_mutation_bytes,
        JsExecutionLimits::MAX_MAX_PENDING_MUTATION_BYTES
    );
    assert_eq!(
        huge.max_output_bytes,
        JsExecutionLimits::MAX_MAX_OUTPUT_BYTES
    );
}

#[test]
fn disabled_js_runtime_returns_script_error() {
    let mut rt = DisabledJsRuntime;
    rt.reset();
    let err = rt.eval("1 + 1", &JsPageContext::default()).unwrap_err();
    match err {
        EngineError::ScriptError(msg) => assert!(msg.contains("disabled")),
        other => panic!("expected ScriptError, got {other:?}"),
    }
}

#[cfg(feature = "js")]
#[test]
fn boa_evaluates_ecmascript_and_exposes_page_context() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext {
        url: "https://example.org/app".to_owned(),
        title: "Example App".to_owned(),
        ..JsPageContext::default()
    };

    let sum = rt.eval("2 + 40", &ctx).expect("arithmetic should succeed");
    assert_eq!(sum, "42");

    let title = rt
        .eval("document.title + ' @ ' + location.href", &ctx)
        .expect("page globals should resolve");
    assert_eq!(title, "Example App @ https://example.org/app");

    let doc_url = rt
        .eval("document.URL", &ctx)
        .expect("document.URL should resolve");
    assert_eq!(doc_url, "https://example.org/app");
}

#[cfg(feature = "js")]
#[test]
fn boa_reports_syntax_and_runtime_errors() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext::default();
    let syntax_err = rt.eval("function (", &ctx).unwrap_err();
    assert!(matches!(syntax_err, EngineError::ScriptError(_)));

    let runtime_err = rt
        .eval("throw new TypeError('adversarial failure')", &ctx)
        .unwrap_err();
    match runtime_err {
        EngineError::ScriptError(msg) => assert!(msg.contains("adversarial failure")),
        other => panic!("expected ScriptError, got {other:?}"),
    }
}

#[cfg(feature = "js")]
#[test]
fn boa_rejects_empty_and_whitespace_scripts() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext::default();
    for empty in ["", "   ", "\n\t\r "] {
        let err = rt.eval(empty, &ctx).unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }
}

#[cfg(feature = "js")]
#[test]
fn boa_rejects_oversized_scripts_before_parsing() {
    let limits = JsExecutionLimits {
        max_script_bytes: 32,
        ..JsExecutionLimits::default()
    };
    let mut rt = BoaJsRuntime::with_limits(limits);
    assert_eq!(rt.limits(), limits);
    let ctx = JsPageContext::default();

    // Even syntactically invalid or whitespace-only oversized input must hit the size cap first.
    for oversized in ["1 + ".repeat(16), " ".repeat(64), "function (".repeat(10)] {
        let err = rt.eval(&oversized, &ctx).unwrap_err();
        match err {
            EngineError::ScriptError(msg) => assert!(msg.contains("maximum allowed size")),
            other => panic!("expected ScriptError, got {other:?}"),
        }
    }
}

#[cfg(feature = "js")]
#[test]
fn boa_terminates_infinite_loops() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext::default();

    for script in ["while (true) {}", "for (;;) {}"] {
        let err = rt.eval(script, &ctx).unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }
}

#[cfg(feature = "js")]
#[test]
fn boa_terminates_deep_recursion() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext::default();
    let err = rt
        .eval("(function f(n) { return f(n + 1); })(0)", &ctx)
        .unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
}

#[cfg(feature = "js")]
#[test]
fn boa_terminates_stack_exhaustion() {
    let limits = JsExecutionLimits {
        stack_size_limit: 32,
        recursion_limit: 1024,
        ..JsExecutionLimits::default()
    };
    let mut rt = BoaJsRuntime::with_limits(limits);
    let ctx = JsPageContext::default();
    let script = "(function f(a, b, c, d, e, f2, g, h) { return a + f(a, b, c, d, e, f2, g, h); })(1,2,3,4,5,6,7,8)";
    let err = rt.eval(script, &ctx).unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
}

#[cfg(feature = "js")]
#[test]
fn boa_terminates_to_string_and_to_primitive_loop_traps() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext::default();

    let to_string_err = rt
        .eval("({ toString() { while (true) {} } })", &ctx)
        .unwrap_err();
    assert!(matches!(to_string_err, EngineError::ScriptError(_)));

    let to_primitive_err = rt
        .eval("({ [Symbol.toPrimitive]() { while (true) {} } })", &ctx)
        .unwrap_err();
    assert!(matches!(to_primitive_err, EngineError::ScriptError(_)));
}

#[cfg(feature = "js")]
#[test]
fn boa_with_limits_enforces_custom_loop_threshold() {
    let ctx = JsPageContext::default();
    let loop_script = "let x = 0; for (let i = 0; i < 20; i++) { x += i; } x";

    let mut tight = BoaJsRuntime::with_limits(JsExecutionLimits {
        loop_iteration_limit: 5,
        ..JsExecutionLimits::default()
    });
    assert!(matches!(
        tight.eval(loop_script, &ctx),
        Err(EngineError::ScriptError(_))
    ));

    let mut sufficient = BoaJsRuntime::with_limits(JsExecutionLimits {
        loop_iteration_limit: 100,
        ..JsExecutionLimits::default()
    });
    assert_eq!(
        sufficient
            .eval(loop_script, &ctx)
            .expect("loop within custom limit should succeed"),
        "190"
    );
}

#[cfg(feature = "js")]
#[test]
fn boa_native_globals_preserve_special_characters_without_injection() {
    let mut rt = BoaJsRuntime::new();
    let tricky_url = "https://example.org/?q=\"a\"&k='b'\\c\nd\re\u{2028}f\u{2029}g\"}; globalThis.pwned = true; //";
    let tricky_title = "Title \"quoted\" 'single' \\slash\\\nline2\r\nsep:\u{2028}\u{2029}`${1+1}`";
    let ctx = JsPageContext {
        url: tricky_url.to_owned(),
        title: tricky_title.to_owned(),
        ..JsPageContext::default()
    };

    assert_eq!(
        rt.eval("location.href", &ctx)
            .expect("location.href should round-trip"),
        tricky_url
    );
    assert_eq!(
        rt.eval("document.URL", &ctx)
            .expect("document.URL should round-trip"),
        tricky_url
    );
    assert_eq!(
        rt.eval("document.title", &ctx)
            .expect("document.title should round-trip"),
        tricky_title
    );
    assert_eq!(
        rt.eval("typeof globalThis.pwned", &ctx)
            .expect("injection check should succeed"),
        "undefined"
    );
}

#[cfg(feature = "js")]
#[test]
fn boa_and_subprocess_runtimes_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<BoaJsRuntime>();
    assert_send_sync::<SubprocessJsRuntime>();
}

#[cfg(feature = "js")]
#[test]
fn boa_persists_globals_and_closures_and_clears_on_reset() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext {
        url: "https://example.org/state".to_owned(),
        title: "State".to_owned(),
        ..JsPageContext::default()
    };

    assert_eq!(rt.eval("globalThis.x = 41", &ctx).unwrap(), "41");
    assert_eq!(rt.eval("globalThis.x + 1", &ctx).unwrap(), "42");

    rt.eval(
        "function makeAdder(base) { return (v) => base + v; } globalThis.add10 = makeAdder(10);",
        &ctx,
    )
    .expect("closure definition should succeed");
    assert_eq!(rt.eval("globalThis.add10(32)", &ctx).unwrap(), "42");

    rt.reset();

    assert_eq!(rt.eval("typeof globalThis.x", &ctx).unwrap(), "undefined");
    assert_eq!(
        rt.eval("typeof globalThis.add10", &ctx).unwrap(),
        "undefined"
    );
    assert_eq!(rt.eval("document.title", &ctx).unwrap(), "State");
}

#[cfg(feature = "js")]
#[test]
fn boa_worker_remains_healthy_after_limit_breaches_and_exceptions() {
    let mut rt = BoaJsRuntime::with_limits(JsExecutionLimits {
        loop_iteration_limit: 64,
        recursion_limit: 24,
        stack_size_limit: 256,
        backtrace_limit: 8,
        max_script_bytes: 1024,
        ..JsExecutionLimits::default()
    });
    let ctx = JsPageContext::default();

    rt.eval("globalThis.alive = 1", &ctx).unwrap();

    assert!(matches!(
        rt.eval("while (true) {}", &ctx),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        rt.eval("(function f(n) { return f(n + 1); })(0)", &ctx),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        rt.eval("({ toString() { while (true) {} } })", &ctx),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        rt.eval("function (", &ctx),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        rt.eval("throw new Error('boom')", &ctx),
        Err(EngineError::ScriptError(_))
    ));

    // Subsequent evaluations on the same realm must still succeed with state intact.
    assert_eq!(rt.eval("globalThis.alive += 41", &ctx).unwrap(), "42");
    assert_eq!(
        rt.eval("let s = 0; for (let i = 0; i < 10; i++) s += i; s", &ctx)
            .unwrap(),
        "45"
    );
}

#[cfg(feature = "js")]
#[test]
fn boa_drop_cleanly_terminates_and_joins_worker_thread() {
    let mut rt = BoaJsRuntime::new();
    let alive = rt.worker_alive_flag();
    // Lazy initialization: creating the runtime or calling reset() before any eval must not spawn
    // a worker thread.
    assert!(!rt.is_worker_running());
    assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));

    rt.reset();
    assert!(!rt.is_worker_running());
    assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));

    assert_eq!(rt.eval("1 + 1", &JsPageContext::default()).unwrap(), "2");
    assert!(rt.is_worker_running());
    assert!(alive.load(std::sync::atomic::Ordering::SeqCst));

    drop(rt);

    // `Drop` closes the command channel and joins the worker thread before returning.
    assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));
}

#[cfg(feature = "js")]
#[test]
fn boa_eval_with_journal_records_mutations_on_persistent_realm_and_discards_failed_eval() {
    use crate::backend::{DomMutation, InMemoryMutationJournal};
    use crate::semantic::NodeId;

    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext {
        url: "https://example.org/journal".to_owned(),
        title: "Journal".to_owned(),
        ..JsPageContext::default()
    };
    let mut journal = InMemoryMutationJournal::new();

    rt.eval("globalThis.label = 'Updated'", &ctx).unwrap();

    let out = rt
        .eval_with_journal(
            "document.setText(7, globalThis.label); document.setAttribute(7, 'data-ok', 'yes'); 'done'",
            &ctx,
            &mut journal,
        )
        .expect("eval_with_journal should succeed");
    assert_eq!(out, "done");

    let recorded = journal.drain();
    assert_eq!(
        recorded,
        vec![
            DomMutation::SetText {
                node_id: NodeId(7),
                text: "Updated".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(7),
                name: "data-ok".to_owned(),
                value: Some("yes".to_owned()),
            },
        ]
    );

    // A script that mutates and then throws must not commit partial mutations to the journal.
    let err = rt
        .eval_with_journal(
            "document.setText(7, 'ShouldNotCommit'); throw new Error('abort')",
            &ctx,
            &mut journal,
        )
        .unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
    assert!(journal.is_empty());

    // Subsequent eval_with_journal after reset works cleanly with fresh host bindings.
    rt.reset();
    let out2 = rt
        .eval_with_journal(
            "document.setText(9, typeof globalThis.label); 'ok'",
            &ctx,
            &mut journal,
        )
        .expect("eval_with_journal after reset should succeed");
    assert_eq!(out2, "ok");
    assert_eq!(
        journal.drain(),
        vec![DomMutation::SetText {
            node_id: NodeId(9),
            text: "undefined".to_owned(),
        }]
    );
}

#[cfg(feature = "js")]
#[test]
fn boa_enforces_pending_mutation_count_and_byte_limits_atomically() {
    use crate::backend::InMemoryMutationJournal;

    let ctx = JsPageContext::default();
    let mut journal = InMemoryMutationJournal::new();

    let mut count_limited = BoaJsRuntime::with_limits(JsExecutionLimits {
        max_pending_mutations: 3,
        ..JsExecutionLimits::default()
    });
    let err = count_limited
        .eval_with_journal(
            "for (let i = 0; i < 4; i++) { document.setText(i, 'ok'); } 'done'",
            &ctx,
            &mut journal,
        )
        .unwrap_err();
    match err {
        EngineError::ScriptError(msg) => {
            assert!(msg.contains("RangeError") || msg.contains("limit"))
        }
        other => panic!("expected ScriptError, got {other:?}"),
    }
    assert!(
        journal.is_empty(),
        "failed mutation count breach must commit zero mutations"
    );

    let mut byte_limited = BoaJsRuntime::with_limits(JsExecutionLimits {
        max_pending_mutation_bytes: 64,
        ..JsExecutionLimits::default()
    });
    let err = byte_limited
        .eval_with_journal(
            "document.setAttribute(1, 'data-payload', 'x'.repeat(100)); 'done'",
            &ctx,
            &mut journal,
        )
        .unwrap_err();
    match err {
        EngineError::ScriptError(msg) => {
            assert!(msg.contains("RangeError") || msg.contains("byte"))
        }
        other => panic!("expected ScriptError, got {other:?}"),
    }
    assert!(
        journal.is_empty(),
        "failed mutation byte breach must commit zero mutations"
    );
}

#[cfg(feature = "js")]
#[test]
fn boa_enforces_max_output_bytes_and_discards_mutations() {
    use crate::backend::InMemoryMutationJournal;

    let mut rt = BoaJsRuntime::with_limits(JsExecutionLimits {
        max_output_bytes: 32,
        ..JsExecutionLimits::default()
    });
    let ctx = JsPageContext::default();
    let mut journal = InMemoryMutationJournal::new();

    let err = rt
        .eval_with_journal(
            "document.setText(1, 'hi'); 'a'.repeat(64)",
            &ctx,
            &mut journal,
        )
        .unwrap_err();
    match err {
        EngineError::ScriptError(msg) => assert!(msg.contains("maximum allowed size")),
        other => panic!("expected ScriptError, got {other:?}"),
    }
    assert!(
        journal.is_empty(),
        "oversized output must discard pending mutations"
    );

    assert_eq!(rt.eval("'ok'", &ctx).unwrap(), "ok");
}

#[cfg(feature = "js")]
#[test]
fn ipc_protocol_round_trips_and_rejects_oversized_frames() {
    use std::io::Cursor;

    use super::protocol::{
        MAX_IPC_FRAME_BYTES, WorkerRequest, WorkerResponse, read_frame, write_frame,
    };

    let mut buf = Vec::new();
    let req = WorkerRequest::Eval {
        script: "1 + 2".to_owned(),
        page: JsPageContext {
            url: "https://example.org".to_owned(),
            title: "Example".to_owned(),
            ..JsPageContext::default()
        },
    };
    write_frame(&mut buf, &req, MAX_IPC_FRAME_BYTES).expect("write_frame should succeed");

    let mut cursor = Cursor::new(buf);
    let decoded: Option<WorkerRequest> =
        read_frame(&mut cursor, MAX_IPC_FRAME_BYTES).expect("read_frame should succeed");
    assert_eq!(decoded, Some(req));

    // Clean EOF returns Ok(None).
    let eof: Option<WorkerRequest> =
        read_frame(&mut cursor, MAX_IPC_FRAME_BYTES).expect("EOF should return None");
    assert_eq!(eof, None);

    // Oversized length prefix is rejected without allocating huge buffers.
    let bad_header = ((MAX_IPC_FRAME_BYTES as u32) + 1).to_be_bytes();
    let mut bad_cursor = Cursor::new(bad_header.as_slice());
    let err = read_frame::<_, WorkerResponse>(&mut bad_cursor, MAX_IPC_FRAME_BYTES).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[cfg(feature = "js")]
#[test]
fn worker_loop_executes_eval_journal_and_reset_over_in_memory_streams() {
    use std::io::Cursor;

    use super::protocol::{
        MAX_IPC_FRAME_BYTES, WorkerRequest, WorkerResponse, read_frame, write_frame,
    };
    use crate::backend::DomMutation;
    use crate::semantic::NodeId;

    let mut input = Vec::new();
    let ctx = JsPageContext {
        url: "https://example.org/worker".to_owned(),
        title: "Worker".to_owned(),
        ..JsPageContext::default()
    };
    write_frame(
        &mut input,
        &WorkerRequest::Init {
            limits: JsExecutionLimits::default(),
        },
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();
    write_frame(
        &mut input,
        &WorkerRequest::Eval {
            script: "globalThis.n = 40; globalThis.n + 2".to_owned(),
            page: ctx.clone(),
        },
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();
    write_frame(
        &mut input,
        &WorkerRequest::EvalWithJournal {
            script: "document.setText(3, String(globalThis.n)); 'ok'".to_owned(),
            page: ctx.clone(),
        },
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();
    write_frame(&mut input, &WorkerRequest::Reset, MAX_IPC_FRAME_BYTES).unwrap();
    write_frame(
        &mut input,
        &WorkerRequest::Eval {
            script: "typeof globalThis.n".to_owned(),
            page: ctx,
        },
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();
    write_frame(&mut input, &WorkerRequest::Shutdown, MAX_IPC_FRAME_BYTES).unwrap();

    let mut output = Vec::new();
    run_js_worker_loop(Cursor::new(input), &mut output).expect("worker loop should succeed");

    let mut out_cursor = Cursor::new(output);
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut out_cursor, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::Ack)
    );
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut out_cursor, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::EvalResult {
            output: "42".to_owned()
        })
    );
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut out_cursor, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::EvalWithJournalResult {
            output: "ok".to_owned(),
            mutations: vec![DomMutation::SetText {
                node_id: NodeId(3),
                text: "40".to_owned(),
            }],
        })
    );
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut out_cursor, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::Ack)
    );
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut out_cursor, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::EvalResult {
            output: "undefined".to_owned()
        })
    );
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut out_cursor, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::Ack)
    );
}

#[cfg(feature = "js")]
#[test]
fn proc_status_vm_rss_parser_extracts_bytes() {
    use super::subprocess::parse_proc_status_vm_rss_bytes;

    let sample = "Name:\tbrowser-app\nVmSize:\t  123456 kB\nVmRSS:\t   4096 kB\nThreads:\t1\n";
    assert_eq!(parse_proc_status_vm_rss_bytes(sample), Some(4096 * 1024));
    assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tno-rss\n"), None);
}

#[cfg(feature = "js")]
#[test]
fn subprocess_startup_timeout_enforces_floor_and_preserves_larger_limits() {
    use super::subprocess::worker_startup_timeout_ms;

    assert_eq!(worker_startup_timeout_ms(120), 10_000);
    assert_eq!(worker_startup_timeout_ms(2_000), 10_000);
    assert_eq!(worker_startup_timeout_ms(10_000), 10_000);
    assert_eq!(worker_startup_timeout_ms(15_000), 15_000);
}

#[cfg(feature = "js")]
#[test]
fn subprocess_new_or_fallback_uses_boa_when_worker_missing() {
    let mut rt = SubprocessJsRuntime::new_or_fallback(None, JsExecutionLimits::default());
    assert_eq!(rt.eval("20 + 22", &JsPageContext::default()).unwrap(), "42");
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_web_engine_spawns_zero_boa_workers_until_evaluate_script() {
    use crate::backend::{PureRustWebEngine, WebEngineBackend};

    let rt = BoaJsRuntime::new();
    let alive = rt.worker_alive_flag();
    assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));

    let mut engine = PureRustWebEngine::new().with_js_runtime(Box::new(rt));
    engine.load_html(
        "https://example.org/static",
        "<html><head><title>Static</title></head><body><p>Hello</p></body></html>",
    );
    // Navigating/loading HTML calls `reset()`, which must remain a no-op until a script runs.
    assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));

    let eval = engine
        .evaluate_script("document.title")
        .expect("lazy worker should start on first evaluate_script");
    assert_eq!(eval, "Static");
    assert!(alive.load(std::sync::atomic::Ordering::SeqCst));

    drop(engine);
    assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));
}

#[cfg(feature = "js")]
#[test]
fn subprocess_idle_reset_and_static_load_html_do_not_spawn_worker() {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use crate::backend::PureRustWebEngine;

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

    let rt = Arc::new(Mutex::new(SubprocessJsRuntime::new(
        SubprocessJsWorkerConfig::new(
            PathBuf::from("/nonexistent/js-worker-binary"),
            JsExecutionLimits::default(),
        ),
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
        "https://example.org/static-subprocess",
        "<html><head><title>Static Subprocess</title></head><body><p>Hello</p></body></html>",
    );
    assert_eq!(
        rt.lock().unwrap().active_worker_pid(),
        None,
        "load_html on a static page must leave active_worker_pid() as None"
    );
}

#[cfg(feature = "js")]
#[test]
fn subprocess_host_rejects_oversized_eval_output_and_terminates_worker() {
    use std::sync::atomic::Ordering;

    use super::protocol::WorkerResponse;

    let limits = JsExecutionLimits {
        max_output_bytes: 32,
        ..JsExecutionLimits::default()
    };
    let (mut rt, terminated) = SubprocessJsRuntime::with_mock_worker_for_test(
        limits,
        42_001,
        vec![WorkerResponse::EvalResult {
            output: "x".repeat(64),
        }],
    );
    assert_eq!(rt.active_worker_pid(), Some(42_001));

    let err = rt.eval("1 + 1", &JsPageContext::default()).unwrap_err();
    match err {
        EngineError::ScriptError(msg) => assert!(msg.contains("maximum allowed size")),
        other => panic!("expected ScriptError, got {other:?}"),
    }
    assert_eq!(rt.active_worker_pid(), None);
    assert!(terminated.load(Ordering::SeqCst));
}

#[cfg(feature = "js")]
#[test]
fn subprocess_host_rejects_oversized_journal_output_and_commits_zero_mutations() {
    use std::sync::atomic::Ordering;

    use super::protocol::WorkerResponse;
    use crate::backend::{DomMutation, InMemoryMutationJournal};
    use crate::semantic::NodeId;

    let limits = JsExecutionLimits {
        max_output_bytes: 32,
        ..JsExecutionLimits::default()
    };
    let (mut rt, terminated) = SubprocessJsRuntime::with_mock_worker_for_test(
        limits,
        42_002,
        vec![WorkerResponse::EvalWithJournalResult {
            output: "y".repeat(64),
            mutations: vec![DomMutation::SetText {
                node_id: NodeId(1),
                text: "ok".to_owned(),
            }],
        }],
    );
    let mut journal = InMemoryMutationJournal::new();

    let err = rt
        .eval_with_journal("1 + 1", &JsPageContext::default(), &mut journal)
        .unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
    assert!(
        journal.is_empty(),
        "oversized output must commit zero mutations"
    );
    assert_eq!(rt.active_worker_pid(), None);
    assert!(terminated.load(Ordering::SeqCst));
}

#[cfg(feature = "js")]
#[test]
fn subprocess_host_rejects_excessive_mutation_count_and_commits_zero_mutations() {
    use std::sync::atomic::Ordering;

    use super::protocol::WorkerResponse;
    use crate::backend::{DomMutation, InMemoryMutationJournal};
    use crate::semantic::NodeId;

    let limits = JsExecutionLimits {
        max_pending_mutations: 2,
        ..JsExecutionLimits::default()
    };
    let (mut rt, terminated) = SubprocessJsRuntime::with_mock_worker_for_test(
        limits,
        42_003,
        vec![WorkerResponse::EvalWithJournalResult {
            output: "ok".to_owned(),
            mutations: vec![
                DomMutation::SetText {
                    node_id: NodeId(1),
                    text: "a".to_owned(),
                },
                DomMutation::SetText {
                    node_id: NodeId(2),
                    text: "b".to_owned(),
                },
                DomMutation::SetText {
                    node_id: NodeId(3),
                    text: "c".to_owned(),
                },
            ],
        }],
    );
    let mut journal = InMemoryMutationJournal::new();

    let err = rt
        .eval_with_journal("1 + 1", &JsPageContext::default(), &mut journal)
        .unwrap_err();
    match err {
        EngineError::ScriptError(msg) => assert!(msg.contains("mutation count")),
        other => panic!("expected ScriptError, got {other:?}"),
    }
    assert!(
        journal.is_empty(),
        "excessive mutation count must commit zero mutations"
    );
    assert_eq!(rt.active_worker_pid(), None);
    assert!(terminated.load(Ordering::SeqCst));
}

#[cfg(feature = "js")]
#[test]
fn subprocess_host_rejects_oversized_mutation_payload_bytes_and_commits_zero_mutations() {
    use std::sync::atomic::Ordering;

    use super::protocol::WorkerResponse;
    use crate::backend::{DomMutation, InMemoryMutationJournal};
    use crate::semantic::{AriaRole, NodeId, SemanticNode};

    let limits = JsExecutionLimits {
        max_pending_mutation_bytes: 64,
        ..JsExecutionLimits::default()
    };

    let mut inserted_node = SemanticNode::new(NodeId(10), AriaRole::Paragraph, "a".repeat(40));
    inserted_node
        .attributes
        .insert("data-extra".to_owned(), "b".repeat(30));

    let rogue_batches = vec![
        vec![DomMutation::SetText {
            node_id: NodeId(1),
            text: "z".repeat(65),
        }],
        vec![DomMutation::SetAttribute {
            node_id: NodeId(2),
            name: "data-key".to_owned(),
            value: Some("v".repeat(60)),
        }],
        vec![DomMutation::InsertNode {
            parent_id: None,
            index: None,
            node: inserted_node,
        }],
    ];

    for (idx, mutations) in rogue_batches.into_iter().enumerate() {
        let (mut rt, terminated) = SubprocessJsRuntime::with_mock_worker_for_test(
            limits,
            42_100 + idx as u32,
            vec![WorkerResponse::EvalWithJournalResult {
                output: "ok".to_owned(),
                mutations,
            }],
        );
        let mut journal = InMemoryMutationJournal::new();

        let err = rt
            .eval_with_journal("1 + 1", &JsPageContext::default(), &mut journal)
            .unwrap_err();
        match err {
            EngineError::ScriptError(msg) => assert!(msg.contains("mutation payload")),
            other => panic!("expected ScriptError, got {other:?}"),
        }
        assert!(
            journal.is_empty(),
            "oversized mutation payload batch #{idx} must commit zero mutations"
        );
        assert_eq!(rt.active_worker_pid(), None);
        assert!(terminated.load(Ordering::SeqCst));
    }
}

#[cfg(feature = "js")]
#[test]
fn worker_loop_eval_batch_with_journal_preserves_order_isolates_errors_and_enforces_limits() {
    use std::io::Cursor;

    use super::protocol::{
        BatchScriptOutcome, MAX_IPC_FRAME_BYTES, WorkerRequest, WorkerResponse, read_frame,
        write_frame,
    };
    use crate::backend::DomMutation;
    use crate::semantic::NodeId;

    let limits = JsExecutionLimits {
        loop_iteration_limit: 500,
        max_pending_mutations: 4,
        ..JsExecutionLimits::default()
    };

    let mut input_bytes = Vec::new();
    write_frame(
        &mut input_bytes,
        &WorkerRequest::Init { limits },
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();
    write_frame(
        &mut input_bytes,
        &WorkerRequest::EvalBatchWithJournal {
            scripts: vec![
                "globalThis.seq = ['a']; document.setText(1, 'first'); 's0'".to_owned(),
                "throw new Error('boom-mid-batch');".to_owned(),
                "while (true) {}".to_owned(),
                "globalThis.seq.push('b'); document.setAttribute(2, 'data-ok', '1'); globalThis.seq.join(',')".to_owned(),
            ],
            page: JsPageContext {
                url: "https://batch.example/".to_owned(),
                title: "Batch".to_owned(),
                ..JsPageContext::default()
            },
        },
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();
    write_frame(
        &mut input_bytes,
        &WorkerRequest::Shutdown,
        MAX_IPC_FRAME_BYTES,
    )
    .unwrap();

    let mut output_bytes = Vec::new();
    run_js_worker_loop(Cursor::new(input_bytes), &mut output_bytes)
        .expect("worker loop should process batch request cleanly");

    let mut reader = Cursor::new(output_bytes);
    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut reader, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::Ack)
    );

    let batch_resp = read_frame::<_, WorkerResponse>(&mut reader, MAX_IPC_FRAME_BYTES)
        .unwrap()
        .expect("expected EvalBatchWithJournalResult frame");
    match batch_resp {
        WorkerResponse::EvalBatchWithJournalResult { results, mutations } => {
            assert_eq!(results.len(), 4);
            assert_eq!(
                results[0],
                BatchScriptOutcome::Ok {
                    output: "s0".to_owned()
                }
            );
            assert!(
                matches!(&results[1], BatchScriptOutcome::Err { message } if message.contains("boom-mid-batch")),
                "script 1 runtime error must be isolated: {:?}",
                results[1]
            );
            assert!(
                matches!(&results[2], BatchScriptOutcome::Err { .. }),
                "script 2 infinite loop must trip loop_iteration_limit: {:?}",
                results[2]
            );
            assert_eq!(
                results[3],
                BatchScriptOutcome::Ok {
                    output: "a,b".to_owned()
                }
            );
            assert_eq!(
                mutations,
                vec![
                    DomMutation::SetText {
                        node_id: NodeId(1),
                        text: "first".to_owned(),
                    },
                    DomMutation::SetAttribute {
                        node_id: NodeId(2),
                        name: "data-ok".to_owned(),
                        value: Some("1".to_owned()),
                    },
                ]
            );
        }
        other => panic!("expected EvalBatchWithJournalResult, got {other:?}"),
    }

    assert_eq!(
        read_frame::<_, WorkerResponse>(&mut reader, MAX_IPC_FRAME_BYTES).unwrap(),
        Some(WorkerResponse::Ack)
    );
}

#[cfg(feature = "js")]
#[test]
fn subprocess_eval_batch_with_journal_executes_multiple_scripts_in_one_ipc_round_trip() {
    use super::protocol::{BatchScriptOutcome, WorkerResponse};
    use crate::backend::{DomMutation, InMemoryMutationJournal};
    use crate::semantic::NodeId;

    let limits = JsExecutionLimits {
        max_script_bytes: 32,
        ..JsExecutionLimits::default()
    };

    // Provide ONLY ONE mock IPC response; executing 3 valid scripts + 1 oversized script must
    // complete in a single IPC round-trip and preserve per-script error isolation.
    let (mut rt, terminated) = SubprocessJsRuntime::with_mock_worker_for_test(
        limits,
        42_200,
        vec![WorkerResponse::EvalBatchWithJournalResult {
            results: vec![
                BatchScriptOutcome::Ok {
                    output: "one".to_owned(),
                },
                BatchScriptOutcome::Err {
                    message: "ReferenceError: missing".to_owned(),
                },
                BatchScriptOutcome::Ok {
                    output: "three".to_owned(),
                },
            ],
            mutations: vec![DomMutation::SetText {
                node_id: NodeId(7),
                text: "batched".to_owned(),
            }],
        }],
    );

    let oversized = "x".repeat(64);
    let scripts = ["'one'", "missing()", oversized.as_str(), "'three'"];
    let mut journal = InMemoryMutationJournal::new();
    let results = rt.eval_batch_with_journal(&scripts, &JsPageContext::default(), &mut journal);

    assert_eq!(results.len(), 4);
    assert_eq!(results[0].as_deref(), Ok("one"));
    assert!(
        matches!(&results[1], Err(EngineError::ScriptError(m)) if m.contains("ReferenceError"))
    );
    assert!(
        matches!(&results[2], Err(EngineError::ScriptError(m)) if m.contains("exceeds maximum"))
    );
    assert_eq!(results[3].as_deref(), Ok("three"));
    assert_eq!(
        journal.drain(),
        vec![DomMutation::SetText {
            node_id: NodeId(7),
            text: "batched".to_owned(),
        }]
    );
    assert!(!terminated.load(std::sync::atomic::Ordering::SeqCst));
}

#[cfg(feature = "js")]
#[test]
fn boa_supports_modern_float16_xsum_and_temporal_features() {
    let mut rt = BoaJsRuntime::new();
    let ctx = JsPageContext::default();

    let float16_sum = rt
        .eval("const a = new Float16Array([1.5, 2.25]); a[0] + a[1]", &ctx)
        .expect("Float16Array should be enabled via boa_engine float16 feature");
    assert_eq!(float16_sum, "3.75");

    let f16_round = rt
        .eval("Math.f16round(1.5)", &ctx)
        .expect("Math.f16round should be enabled via boa_engine float16 feature");
    assert_eq!(f16_round, "1.5");

    let precise_sum = rt
        .eval("Math.sumPrecise([1e20, 1, -1e20])", &ctx)
        .expect("Math.sumPrecise should be enabled via boa_engine xsum feature");
    assert_eq!(precise_sum, "1");

    let temporal_date = rt
        .eval(
            "Temporal.PlainDate.from('2026-12-20').add({ days: 5 }).toString()",
            &ctx,
        )
        .expect("Temporal.PlainDate should be enabled via boa_engine temporal feature");
    assert_eq!(temporal_date, "2026-12-25");
}

#[cfg(feature = "js")]
#[test]
fn boa_exposes_readonly_navigator_gpc_and_dnt_across_sync_and_reset() {
    let mut rt = BoaJsRuntime::new();

    // Default context: GPC = true, DNT = false (null).
    let default_ctx = JsPageContext {
        url: "https://example.org/".to_owned(),
        title: "Default Privacy".to_owned(),
        ..JsPageContext::default()
    };
    assert_eq!(
        rt.eval(
            "typeof navigator.globalPrivacyControl + ':' + (navigator.globalPrivacyControl === true) + ':' + (navigator.doNotTrack === null)",
            &default_ctx,
        )
        .expect("default navigator privacy signals should evaluate"),
        "boolean:true:true"
    );

    // Read-only protection: scripts cannot overwrite navigator properties.
    assert_eq!(
        rt.eval(
            "navigator.globalPrivacyControl = false; navigator.doNotTrack = '0'; String(navigator.globalPrivacyControl) + ':' + String(navigator.doNotTrack)",
            &default_ctx,
        )
        .expect("readonly assignment in sloppy mode should not mutate navigator"),
        "true:null"
    );

    // Toggle both flags live via sync_page_globals: GPC = false, DNT = true ("1").
    let toggled_ctx = JsPageContext {
        url: "https://example.org/".to_owned(),
        title: "Default Privacy".to_owned(),
        global_privacy_control: false,
        send_do_not_track: true,
    };
    assert_eq!(
        rt.eval(
            "typeof navigator.globalPrivacyControl + ':' + (navigator.globalPrivacyControl === false) + ':' + (navigator.doNotTrack === '1')",
            &toggled_ctx,
        )
        .expect("toggled navigator privacy signals should evaluate"),
        "boolean:true:true"
    );

    // Resetting the realm preserves accurate navigator projection on the next evaluation.
    rt.reset();
    let both_on_ctx = JsPageContext {
        url: "https://example.org/after-reset".to_owned(),
        title: "After Reset".to_owned(),
        global_privacy_control: true,
        send_do_not_track: true,
    };
    assert_eq!(
        rt.eval(
            "String(navigator.globalPrivacyControl === true) + ':' + String(navigator.doNotTrack === '1')",
            &both_on_ctx,
        )
        .expect("navigator signals after reset should evaluate"),
        "true:true"
    );
}
