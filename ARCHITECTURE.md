# PostProbe Architecture

**PostProbe** is a deterministic, AST-driven security auditing platform for cross-window messaging (`window.postMessage`, `MessagePort`, and iframe/popup boundaries). A single pure-TypeScript analysis engine (`@postprobe/core`) powers three delivery surfaces:

1. **Browser Extension (`@postprobe/extension`)** — Chrome & Firefox MV3 DevTools workbench with fail-open `MAIN`-world hooking.
2. **Static CLI & GitHub Action (`@postprobe/cli`)** — CI/CD repository scanner supporting JS/TS/JSX/TSX and emitting native SARIF 2.1.0.
3. **Caido Plugin (`@postprobe/caido-plugin`)** — Desktop security testing integration with SQLite persistence and HTTP-cache JS bundle + source-map enrichment.

---

## System Data Flow

```text
+-------------------------------------------------------------------+
| Live Target Page (Browser)                                        |
|  [main-world.content.ts] (<15KB, zero deps, doc_start, MAIN)      |
|   - Function.prototype.bind WeakMap recovery                      |
|   - APM wrapper unwrapping (Sentry, Datadog, NR, Zone.js, jQuery) |
|   - addEventListener('message') / onmessage / MessagePort /       |
|     Window.prototype.postMessage + own window.postMessage         |
+---------------------------------+---------------------------------+
                                  | Randomized CustomEvent channel
                                  v (never pollutes window.postMessage)
+---------------------------------+---------------------------------+
| [isolated.content.ts] -> [background.ts] (MV3 Service Worker)     |
|  - chrome.storage.session persistence                             |
|  - webRequest.onHeadersReceived (XFO, CSP frame-ancestors, COOP)  |
|  - Fetches scriptUrl on demand for external helper resolution     |
|  - Caido Proxy Sentinel: POST http://postprobe.caido.local/ingest |
|    with X-PostProbe-Token header (routed through Caido proxy)     |
+--------------------+---------------------------+------------------+
                     |                           | Proxy-Intercepted Sentinel
                     v                           v (or Manual JSON Import)
+--------------------+----------+   +------------+------------------+
| DevTools 3-Pane React UI      |   | Caido Plugin (QuickJS + Vue)  |
| - Frame tree & reachability   |   | - sdk.events.onInterceptRequest|
| - AST-annotated source viewer |   | - SQLite (sdk.meta.db())      |
| - Findings / Schema / Fix     |   | - sdk.requests JS + .map      |
+--------------------+----------+   |   bundle helper enrichment    |
                     |              +------------+------------------+
                     |                           |
                     +-------------+-------------+
                                   |
                                   v
+----------------------------------+--------------------------------+
| @postprobe/core (Pure TS, Zero DOM & Zero Node Runtime Deps)      |
|  - js-parser.ts (acorn) + regexp-tree + @jridgewell/trace-mapping |
|  - scope-tracker -> sink-walker -> helper-resolver -> rules 1..7  |
|  - non-window channel filtering (Worker / WebSocket / SSE / Port) |
|  - schema-extractor + reachability + noise-db + SARIF/MD/Fix/Test |
+----------------------------------+--------------------------------+
                                   ^
                                   | ESTree-normalized AST
+----------------------------------+--------------------------------+
| @postprobe/cli (@babel/parser for TS/TSX/JSX/JS)                  |
|  - Parallel repo scan -> Table / JSON / SARIF 2.1.0 / Markdown    |
|  - Vitest regression test emission & GitHub Action                |
+-------------------------------------------------------------------+
```

---

## Key Architectural Invariants

1. **Pure-TS Core & QuickJS Runtime Compatibility (`@postprobe/core`, `@postprobe/caido-backend`):**
   - Zero DOM APIs and zero Node built-ins (`fs`, `path`, `process`, `Buffer`) in `@postprobe/core` so the exact same engine runs in MV3 workers, Caido's QuickJS backend runtime, and Node.js CLI processes.
   - Caido's compiled backend bundle (`packages/caido-plugin/packages/backend/dist/index.js`) is AST-verified in unit tests to contain zero forbidden runtime calls (`new URL(...)`, `require(...)`, `process.*`, `Buffer.*`, `window.*`, `document.*`). URL normalization and `.map` relative URL resolution use pure-JS string helpers.
2. **Caido-Native Proxy Sentinel Ingest (`DOMLogger++` Pattern):**
   - Caido QuickJS plugins cannot bind standalone localhost HTTP servers. Instead, `@postprobe/extension` syncs batches via `POST http://postprobe.caido.local/ingest` with `X-PostProbe-Token`, intercepted directly by `sdk.events.onInterceptRequest` inside Caido's proxy pipeline (with manual JSON import in the Caido UI as a zero-proxy fallback).
3. **True Compiler-Frontend Parsing:**
   - JavaScript runtime snippets (`fn.toString()`) and bundles are parsed with `acorn`, supporting named functions, anonymous expressions, arrow functions, async handlers, destructured parameters, and object/class method shorthands.
   - TypeScript/JSX files in the CLI are parsed with `@babel/parser` and normalized to ESTree before entering `@postprobe/core`.
   - Regular expressions (literals, `new RegExp(...)`, and implicit `String.prototype.search(...)` strings) are parsed into true RegExp ASTs using `regexp-tree`—never regex-on-regex.
4. **Zero-False-Positive (0-FP) Semantics:**
   - Receiver vs. argument direction is strictly distinguished (`e.origin.includes(...)` is vulnerable; `ALLOWLIST.includes(e.origin)` and `ALLOWED_SET.has(e.origin)` are safe).
   - Non-window event sources (`WebSocket`, `EventSource`, Dedicated `Worker`, `AudioWorkletProcessor`, `BroadcastChannel`, `MessagePort` `PP-001`) are filtered by AST constructor/context tracking to prevent false positives on same-origin worker or socket traffic.
   - Control-flow guards verify unconditional termination (`return` / `throw`) and branch coverage.
   - Outgoing `postMessage(..., "*")` findings are gated by sensitive payload detection so benign UI telemetry (`resize`, `ping`) is not flagged.
5. **Non-Destructive Browser Instrumentation:**
   - The `MAIN`-world hook caches native prototypes prior to patching (including both `Window.prototype.postMessage` and Blink's own `window.postMessage` property), wraps every hook in fail-open `try/catch` blocks, prevents recursion with a re-entrancy lock, and avoids hooking `eval`, `Reflect.apply`, or global `Object.defineProperty`.

---

## Design Tradeoffs & Known Static-Analysis Limitations

- **Intra-procedural vs. Whole-Program Taint:** `@postprobe/core` performs fast intra-procedural taint tracking from `event.data` to sinks plus targeted inter-procedural resolution for origin-validation helpers (`helper-resolver.ts`) across single files/bundles. Cross-file ES module imports (`import { isTrustedOrigin } from './security'`) are intentionally not resolved across module graphs in v1.0 to keep CLI scans deterministic and fast.
- **Dynamic Origin Expressions:** Origin checks computed via runtime-fetched remote config or opaque dynamic `RegExp(variable)` cannot be statically proved safe or unsafe; PostProbe reports lower confidence or requires helper/bundle context rather than guessing.
- **Bound & Native Wrappers:** Functions wrapped prior to `document_start` or built-in C++ bindings appear as `[native code]` and are surfaced cleanly as unparseable rather than throwing parser errors.
- **Bundled Minified Closures:** When `fn.toString()` captures a closure referencing module-scoped `ALLOWED_ORIGINS` or `checkOrigin()`, accurate resolution requires either the CLI's full-file AST or the extension/Caido background script's bundle fetch + source-map enrichment.
