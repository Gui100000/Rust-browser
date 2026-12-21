# ADR 0009: Process-Isolated Pure-Rust JavaScript Worker Subprocess (`boa_engine`)

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Gui100000 / Rust-browser Architecture Team (`[META: OK] [HUMAN: OK]`)

---

## Context

**Rust-browser** executes untrusted page JavaScript using the 100% Pure-Rust `boa_engine` interpreter (never C++ V8 or `deno_core`, which are banned in [`deny.toml`](../../deny.toml) under [ADR 0001](./0001-pure-rust-workspace-boundaries.md) and [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md)).

Running untrusted scripts strictly inside the main browser process creates reliability and isolation hazards:

1. **Runaway Execution & Resource Exhaustion:** Infinite loops, deep recursion, or memory-heavy scripts can stall a thread or exhaust heap budgets if only cooperative VM limits exist without an external process kill boundary.
2. **Fault Containment:** A worker crash, OOM abort, or hung script must never take down the host browser UI, MCP/CDP orchestrator, or other tabs.
3. **Cross-Device Portability:** Desktop hosts can spawn isolated worker subprocesses, whereas constrained mobile/embedded or `--no-default-features` targets require the JS engine seam to remain optional and cleanly decoupled.

## Decision

### 1. Process-Isolated `SubprocessJsRuntime` Over Framed Stdio IPC

[`crates/web-engine/src/js/subprocess.rs`](../../crates/web-engine/src/js/subprocess.rs) (landed in PR `#315`) implements `SubprocessJsRuntime` behind the `JsRuntime` trait in [`crates/web-engine/src/js/mod.rs`](../../crates/web-engine/src/js/mod.rs), executing `boa_engine` inside a dedicated child process launched via `browser-app --js-worker` ([`crates/browser-app/src/main.rs`](../../crates/browser-app/src/main.rs)):

- **Length-Prefixed JSON Stdio Framing:** [`crates/web-engine/src/js/protocol.rs`](../../crates/web-engine/src/js/protocol.rs) defines `WorkerRequest` (`Init`, `Eval`, `EvalWithJournal`, `EvalBatchWithJournal`, `Reset`, `Shutdown`) and `WorkerResponse` (`Ack`, `EvalResult`, `EvalWithJournalResult`, `EvalBatchWithJournalResult`, `Error`) exchanged via 4-byte big-endian length-prefixed `serde_json` frames (`read_frame` / `write_frame`).
- **Hard Frame Ceiling:** Every inbound and outbound IPC frame is bounded by `MAX_IPC_FRAME_BYTES` (`16 MiB`), rejecting zero-length or oversized frames fail-closed before allocation.
- **Deterministic Execution Limits:** `SubprocessJsWorkerConfig` clamps and propagates `JsExecutionLimits` on worker startup (`WorkerRequest::Init`), enforcing consistent operation, recursion, and timeout limits inside the worker's `BoaContextEngine`.
- **Host Watchdog & Kill-on-Timeout:** The host enforces wall-clock deadlines using a non-blocking watchdog loop (`WATCHDOG_POLL_INTERVAL = 15 ms`, startup timeout floor `WORKER_STARTUP_TIMEOUT_FLOOR_MS = 10_000 ms`). On timeout, malformed IPC, or unexpected EOF, the host terminates and reaps the child process so subsequent navigations recover cleanly with a fresh worker.

### 2. Pure-Rust & Cross-Device Invariants

- The entire subprocess runtime and IPC protocol remain 100% Pure Rust with `#![forbid(unsafe_code)]` and zero C/C++ FFI.
- JavaScript execution remains feature-gated behind `web-engine/js` (forwarded by `browser-app/js` and `browser-app-ffi/js`), keeping `--no-default-features` minimal and mobile builds free of `boa_engine`.
- In-process `BoaJsRuntime` remains available behind the same `JsRuntime` trait for unit tests and host platforms where spawning subprocesses is restricted.

## Consequences

### Positive
- Isolates untrusted page JavaScript in a killable OS process so runaway loops or worker crashes cannot wedge or crash `BrowserApp`.
- Batched execution (`EvalBatchWithJournal`) amortizes IPC round-trips while preserving deterministic DOM mutation journaling.
- Keeps the runtime 100% Pure Rust, `#![forbid(unsafe_code)]`, and fully compatible with `deny.toml`.

### Negative / Trade-offs
- Adds modest process-spawn and JSON serialization overhead on first script evaluation compared to in-process execution.
- Mobile/sandboxed platforms (Android/iOS) that disallow arbitrary child-process spawning continue to rely on the in-process `BoaJsRuntime` fallback behind the same `JsRuntime` trait.

## Verification

- `cargo test -p web-engine --features js`
- `cargo test -p browser-app --features js`
- `cargo test -p web-engine --no-default-features`
- `cargo deny check advisories licenses bans sources`
