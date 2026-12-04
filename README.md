# PostProbe

[![CI](https://github.com/amramd/postprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/amramd/postprobe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![TypeScript 5](https://img.shields.io/badge/TypeScript-5.9-blue.svg)](tsconfig.base.json)
[![Benchmark Accuracy](https://img.shields.io/badge/Benchmark-9%2F9%20TP%20%7C%200%2F9%20FP-10b981.svg)](benchmarks/verify.test.ts)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](packages/core/src/remediate/sarif.ts)

![PostProbe DevTools Workbench](docs/devtools-workbench.png)

**PostProbe** is an open-source, deterministic, AST-driven security auditing platform for JavaScript cross-window messaging (`window.postMessage`, `MessagePort`, and iframe/popup boundaries).

Built on a single pure-TypeScript AST & RegExp-AST engine (`@postprobe/core`), PostProbe runs identically across:

- **Chrome & Firefox MV3 DevTools Extension** (`@postprobe/extension`) — zero-dependency `< 15KB` fail-open `MAIN`-world hooking (`Function.prototype.bind` WeakMap recovery, APM unwrapping), `webRequest` header reachability (`XFO`, `CSP frame-ancestors`, `COOP`), and a 3-pane dark workbench.
- **Static Repository CLI & GitHub Action** (`@postprobe/cli`) — fast JS/TS/JSX/TSX scanning via `@babel/parser`, native **SARIF 2.1.0** output for GitHub Code Scanning, and Vitest regression test generation.
- **Official Caido Desktop Plugin** (`@postprobe/caido-plugin`) — SQLite persistence per project, proxy-sentinel ingest (`http://postprobe.caido.local/ingest` + `X-PostProbe-Token`), cached JS bundle + `.map` source-map helper enrichment via `sdk.requests`, and deduplicated 1-click `sdk.findings.create` promotion.

> **Defensive Scope:** PostProbe is strictly a defensive static/dynamic analysis, visibility, and remediation platform. It does not perform automated exploitation or payload weaponization.

---

## Detection Rules (`PP-001` – `PP-007`)

| Rule ID | Title | CWE | What It Catches | Zero-FP Safe Baselines |
| :--- | :--- | :--- | :--- | :--- |
| **`PP-001`** | Missing Origin Validation | CWE-345 / CWE-940 | `event.data` reaches DOM XSS, navigation, `fetch`/XHR, storage, or state action with zero `event.origin` / `event.source` checks. | Console-only or benign UI resize/ping telemetry; `WebSocket`/`EventSource`/Dedicated `Worker`/`MessagePort` channels; resolved strict helper functions. |
| **`PP-002`** | Weak Substring / Prefix / Suffix Origin Check | CWE-346 | `event.origin.startsWith()`, `.endsWith()`, `.includes()`, `.indexOf()` (including `toLowerCase()` aliases, `~indexOf`, `=== -1`). | `ALLOWED_ORIGINS.includes(event.origin)`, `ALLOWED_SET.has(event.origin)`, `new URL(e.origin).origin === ...`. |
| **`PP-003`** | Flawed Regular Expression Origin Guard | CWE-185 | True RegExp AST audit (`regexp-tree`) for missing `^`/`$`, unescaped `.`, top-level `\|` anchor precedence (`/^a\|b$/`), `new RegExp()`, and implicit `.search("...")`. | Properly anchored, dot-escaped, grouped patterns such as `/^https:\/\/(a\|b)\.trusted\.local$/`. |
| **`PP-004`** | Null-Origin / Sandboxed Origin Pitfall | CWE-346 | Explicit trust of `"null"`, `"null"` in allowlists, or `event.origin === window.origin` without rejecting `"null"`. | Explicit `if (e.origin === 'null') return;` prior to self-origin comparison. |
| **`PP-005`** | Control-Flow Bypass / Ineffective Guard | CWE-345 | `if (e.origin !== ALLOWED) { console.warn(...); }` lacking `return`/`throw`, unguarded `else`, or partial `switch` coverage. | Dominating early `return`/`throw` guard before `event.data` consumption. |
| **`PP-006`** | Wildcard `targetOrigin: "*"` With Sensitive Payload | CWE-200 | Outgoing `postMessage(payload, "*")` carrying tokens, JWTs (`eyJ...`), sessions, CSRF, cookies, or secrets. | Benign UI signaling like `postMessage({ type: 'resize', height: 420 }, '*')`. |
| **`PP-007`** | Unvalidated `event.source` Reply / Trust | CWE-345 | `event.source.postMessage(..., "*")` or replying to `event.source` without valid origin verification. | Strict origin check followed by `event.source.postMessage(reply, event.origin)`. |

---

## Quickstart

### 1. Build Monorepo

```bash
pnpm install
pnpm build
pnpm test
```

### 2. CLI Static Repository Scanner

![PostProbe CLI Output](docs/cli-scan.png)

```bash
# Scan a repository and display a summary table
npx @postprobe/cli scan ./src

# Emit SARIF 2.1.0, Vitest regression stubs, and fail CI on high/critical issues
npx @postprobe/cli scan ./src \
  --format sarif \
  --output postprobe.sarif \
  --fail-on high \
  --emit-tests ./tests/postprobe-regressions
```

### 3. GitHub Action (Code Scanning SARIF)

See [`.github/workflows/postprobe-example.yml`](.github/workflows/postprobe-example.yml):

```yaml
- name: Run PostProbe Scan
  uses: amramd/postprobe/packages/cli@v1.0.0
  with:
    path: ./src
    fail-on: high
    sarif-file: postprobe.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: postprobe.sarif
```

### 4. Chrome & Firefox MV3 Extension

```bash
# Build Chrome MV3 (.output/chrome-mv3) and Firefox MV3 (.output/firefox-mv3)
pnpm --filter @postprobe/extension build
pnpm --filter @postprobe/extension build:firefox
```

Load `packages/extension/.output/chrome-mv3` via `chrome://extensions` (Developer Mode → Load unpacked), or load `packages/extension/.output/firefox-mv3/manifest.json` in `about:debugging`, then open DevTools → **PostProbe**.

### 5. Caido Desktop Plugin

```bash
pnpm --filter @postprobe/caido-plugin build
```

Install `packages/caido-plugin/dist/plugin_package.zip` (or `release-artifacts/postprobe-caido-plugin-v1.0.0.zip`) in Caido Desktop → **Plugins → Install Package**.

To stream live captures from the browser extension into Caido while browsing through Caido's proxy, enable **Caido Bridge** in the extension popup targeting `http://postprobe.caido.local/ingest` (or import JSON directly in the Caido PostProbe tab). To keep sentinel ingest requests out of your Caido HTTP History table, apply this HTTPQL exclusion filter:

```httpql
req.host.ne:"postprobe.caido.local"
```

---

## Reproducible Benchmark & Real-World OSS Verification

### 9-Case Vulnerable vs. Hardened Benchmark (`benchmarks/`)

PostProbe enforces **9/9 True Positives / 0/9 False Positives** (plus mangled minified bundle detection) across `benchmarks/vuln-app` and `benchmarks/hardened-app`:

| Case | Scenario | Expected Rule | CLI (`@postprobe/cli`) | MV3 Extension (Playwright) | Hardened Counterpart |
| :--- | :--- | :--- | :---: | :---: | :---: |
| Case 1 | Missing origin → `innerHTML` | `PP-001` | Detected | Detected | 0 FP (`Set.has`) |
| Case 2 | `e.origin.startsWith(...)` → `fetch()` | `PP-002` | Detected | Detected | 0 FP (`ALLOWED.includes(e.origin)`) |
| Case 3 | Unescaped dot + unanchored RegExp → `location.href` | `PP-003` | Detected | Detected | 0 FP (`new URL(e.origin).origin`) |
| Case 4 | Top-level alternation precedence `/^a\|b$/` | `PP-003` | Detected | Detected | 0 FP (`/^https:\/\/(a\|b)\.trusted\.local$/`) |
| Case 5 | Explicit `e.origin === "null"` → `localStorage` | `PP-004` | Detected | Detected | 0 FP (explicit `"null"` rejection) |
| Case 6 | Guard missing `return` → `eval()` | `PP-005` | Detected | Detected | 0 FP (early `return`) |
| Case 7 | Wildcard `postMessage({ access_token }, "*")` | `PP-006` | Detected | Detected | 0 FP (benign `resize` + scoped token) |
| Case 8 | `fn.bind(this)` + external `checkOrigin(o)` helper | `PP-002` | Detected (`helperResolved`) | Detected (`isBoundRecovered` + `helperResolved`) | 0 FP (bound + strict `Set` helper) |
| Case 9 | Unvalidated `event.source.postMessage(..., "*")` reply | `PP-007` | Detected | Detected | 0 FP (validated origin + `e.origin` reply) |
| Minified | Mangled bundle (`a,b,o,d`), destructuring + `.bind(b)` | `PP-002` | Detected (`helperResolved`) | Detected (`isBoundRecovered` + `helperResolved`) | N/A |
| **Total** | **9 Vulnerable + Minified / 9 Hardened** | **9/9 TP, 0/9 FP** | **9/9 TP, 0/9 FP** | **9/9 TP, 0/9 FP (0 page errors)** | **0 False Positives** |

### Real-World Open-Source Hardening

Tested across **4 real open-source codebases** (`excalidraw`, `hoppscotch`, `open-webui`, `storybook` — 3,096 scanned JS/TS/JSX/TSX source files). Diagnosed and eliminated real-world false positives from `WebSocket`, `EventSource`, Dedicated `Worker`, `AudioWorkletProcessor`, and capability-transferred `MessagePort` channels while preserving detection on `window` message boundaries; minimized regression fixtures are locked in [`packages/core/tests/realworld-regressions.test.ts`](packages/core/tests/realworld-regressions.test.ts).

---

## Documentation

- [Architecture & Design Tradeoffs](ARCHITECTURE.md)
- [Execution Plan](PLAN.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [MIT License](LICENSE)
