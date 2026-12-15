# Pure-Rust Web Compatibility & Honest Limitations

**Rust-browser** is built on a **100% Pure-Rust** engine stack (zero C/C++ `-sys` crates, zero Chromium/Blink, zero Gecko, zero WebKit). This design delivers deterministic memory safety, fast portable compilation across Desktop/Android/iOS, fail-closed taint security, and clean AI grounding—but it also means real-world compatibility on heavy modern web applications differs from mainstream C++ browser engines.

This document honestly describes **what works today** on `main` and **where real-world limitations remain**.

---

## 1. What Works Today (Verified on `main`)

| Subsystem | Pure-Rust Stack | Current Capabilities |
| --- | --- | --- |
| **HTML & DOM** | `html5ever` | Spec-compliant HTML5 tokenization and tree construction, semantic landmark/form/link extraction, HTML `lang` inheritance, W3C AccName & `aria-describedby` computation. |
| **CSS & Layout** | `muskitty-css-parser`, `dom/media.rs`, `taffy` | Block and Flexbox layout, responsive `@media` queries (viewport width/height, `prefers-color-scheme`, `prefers-reduced-motion`), core box/color/typography styling (`dom/values.rs`, `dom/style.rs`). |
| **Rendering & Viewports** | `vello_cpu` + `parley` (`vector-render`), `egui` + `wgpu` (Desktop), Android `Bitmap` + `AccessibleViewportView` | Pure-Rust CPU RGBA vector/text rasterization with bundled Liberation Sans font (plus `epaint_default_fonts` for desktop chrome), Set-of-Mark visual overlays, live scrolling RGBA viewports on Windows/Linux/macOS and Android `arm64-v8a`. |
| **Networking & TLS** | `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, `miniz_oxide`, `brotli-decompressor`, `encoding_rs` | Live HTTP/1.1 & HTTPS GET/POST, redirects, cookie jar, gzip/deflate/Brotli decompression, charset decoding, and fail-closed IPv4/IPv6 SSRF & DNS-rebinding protection. |
| **JavaScript & Wasm** | `boa_engine` (worker thread), `wasmi 2.0` | Per-page isolated ECMAScript execution for basic scripts and deterministic fuel-metered WebAssembly execution (`WasmExecutionReport::fuel_consumed`). |
| **Accessibility & AI Grounding** | AccessKit `0.25.2`, Android `AccessibilityNodeProvider`, `file-normalizer`, `agent-mcp` | Native desktop & Android assistive trees, 4-channel document normalization (100% code indentation preservation), Merkle semantic diffing, MCP `2026-07-28` (`--mcp-stdio`, `--mcp-http`), and CDP WebSocket (`--remote-debugging-port`). |

---

## 2. Known Real-World Limitations (Heavy Modern SPAs & Sites)

Because Rust-browser does **not** embed Chromium/Blink, Gecko, or WebKit, complex single-page applications (SPAs) and media-heavy sites will encounter missing features:

### Layout & Visual CSS
- **Complex CSS Grid & Subgrid:** Basic block and Flexbox layouts work via `taffy`, but intricate multi-track CSS Grid templates, subgrid, container queries, `position: sticky`, CSS animations/transitions, `backdrop-filter`, and complex z-index stacking contexts are not yet at Blink/Gecko parity.
- **SVG & Custom Shaders:** Inline SVG rendering, SVG filters, and complex CSS gradients/masks are limited in the current `vello_cpu` vector pass. Full GPU viewport integration (`anyrender_vello`/`blitz-dom`) is planned in Phase 4 ([`docs/roadmap.md`](./roadmap.md)).

### JavaScript & Web Platform APIs
- **WHATWG DOM / WebIDL Surface:** `boa_engine` provides a Pure-Rust ECMAScript runtime, not a full browser WebIDL implementation. Heavy client-rendered SPAs (such as React/Next.js hydration apps, YouTube, Gmail, Google Docs, Figma, Discord, or X) rely on extensive DOM/Web APIs—including `fetch`, `AbortController`, `MutationObserver`, `ResizeObserver`, `IntersectionObserver`, `ShadowRoot` / Custom Elements, `IndexedDB`, `ServiceWorker`, `WebWorker`, and `history.pushState`—that are either partial or not yet implemented.
- **No JIT Compilation:** Both `boa_engine` and `wasmi 2.0` run as Pure-Rust interpreters (intentionally avoiding C++/W^X JIT toolchains for iOS/sandbox portability). Compute-heavy JS bundles run slower than V8/SpiderMonkey/JavaScriptCore.

### Graphics, Media & DRM
- **Canvas 2D, WebGL & WebGPU:** Web-facing `<canvas>` 2D, WebGL 1/2, and WebGPU APIs are not implemented.
- **Streaming Video, WebRTC & DRM:** HTML5 `<video>` hardware decoding, Media Source Extensions (MSE), WebRTC peer connections, and Encrypted Media Extensions (EME / Widevine / FairPlay DRM) are not supported. Streaming platforms (YouTube, Netflix, Spotify Web, Twitch) will not play DRM or MSE video streams.

### Fonts & Internationalization
- **Non-Latin Script Fallback:** The bundled Liberation Sans font (`web-engine/vector-render`) and `epaint_default_fonts` (`browser-ui/gui-wgpu`) cover Latin, Greek, and Cyrillic text cleanly, but system-wide font fallback for CJK (Chinese/Japanese/Korean), Arabic/Hebrew BiDi shaping, Indic scripts, and color emoji is currently limited without platform font-discovery stacks (CoreText/DirectWrite/Fontconfig).

### Networking Protocols
- **HTTP/2, HTTP/3 & Page WebSockets:** `web-engine/net` currently implements HTTP/1.1 over TLS 1.2/1.3. HTTP/2 multiplexing, HTTP/3 (QUIC), page-initiated `WebSocket`, `EventSource` (SSE), and `WebTransport` are not yet implemented.

---

## 3. Recommended Use Cases & Transparent Diagnostics

Today, Rust-browser works best for:
- **Static & server-rendered web pages:** Documentation sites, technical blogs, Wikipedia/reference articles, news, and simple HTML forms.
- **AI Agent Grounding & Automation:** Headless/hybrid browsing via MCP `2026-07-28` (`--mcp-stdio`, `--mcp-http`) and CDP (`--remote-debugging-port`), with Set-of-Mark visual grounding, Zero-Token Sleep human handoff, and fail-closed taint security.
- **Document & Media Normalization:** Local HTML, Markdown, plain text, PDF, DOCX, and audio normalization into 4-channel LLM-ready bundles with 100% code indentation preservation.

When a page uses an unsupported web platform API (such as WebGL, EME/DRM, or WASI Preview 2), `web-engine` emits a structured `CompatibilityDiagnostic` rather than panicking or failing silently. See [`docs/roadmap.md`](./roadmap.md) for the Phase 4–6 roadmap covering GPU viewport rendering (`anyrender_vello`/`blitz-dom`) and expanded web platform parity.
