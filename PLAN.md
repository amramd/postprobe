# PostProbe Execution Plan

> Deterministic, AST-driven security auditing platform for JavaScript cross-window messaging (`window.postMessage`, `MessagePort`, and iframe/popup boundaries).

---

## Repository Structure

```text
postprobe/
├── package.json
├── pnpm-workspace.yaml
├── turbo.json
├── tsconfig.base.json
├── eslint.config.mjs
├── .prettierrc
├── .gitignore
├── PLAN.md
├── ARCHITECTURE.md
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── LICENSE
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── postprobe-example.yml
├── packages/
│   ├── core/                        # @postprobe/core — Pure TS AST engine (zero DOM/Node deps)
│   ├── cli/                         # @postprobe/cli — Static repo scanner + GitHub Action
│   ├── extension/                   # @postprobe/extension — Chrome & Firefox MV3 (WXT + React + Tailwind)
│   └── caido-plugin/                # @postprobe/caido-plugin — Official Caido Plugin SDK package
└── benchmarks/                      # Reproducible 0-FP & 100%-TP proof suite (vuln-app + hardened-app)
```

---

## Verified Dependency Matrix

| Package | Version | Purpose |
| :--- | :--- | :--- |
| `typescript` | `~5.9.3` | Strict TypeScript 5 compiler across all workspaces |
| `acorn` | `^8.19.0` | Browser/Caido JS AST parsing |
| `regexp-tree` | `^0.1.27` | True RegExp AST inspection |
| `@jridgewell/trace-mapping` | `^0.3.31` | Source map position & source resolution |
| `@babel/parser` | `^8.1.5` | CLI TS/TSX/JSX AST parsing |
| `wxt` | `^0.21.5` | Chrome & Firefox MV3 extension framework |
| `@wxt-dev/module-react` | `^1.2.2` | React 18 integration for WXT |
| `react` / `react-dom` | `^18.3.1` | Extension UI |
| `tailwindcss` / `@tailwindcss/vite` | `^4.3.5` | Extension dark UI styling |
| `@caido/sdk-backend` / `@caido/sdk-frontend` | `0.60.0` | Official Caido Plugin SDK |
| `@caido-community/dev` | `0.1.7` | Caido plugin packager |
| `vue` / `@vitejs/plugin-vue` | `^3.5.47` / `^6.1.1` | Caido frontend UI |
| `commander` / `fast-glob` | `^15.1.0` / `^3.3.3` | CLI argument parsing and file discovery |
| `vitest` / `playwright` | `^5.1.2` / `^1.65.2` | Unit, integration, and MV3 extension E2E testing |
| `turbo` / `tsup` | `^2.11.13` / `^9.0.0` | Monorepo task orchestration and bundling |
| `eslint` / `typescript-eslint` / `prettier` | `^10.16.0` / `^8.74.0` / `^3.10.2` | Code quality and formatting |

---

## Rule Matrix

| Rule ID | Title | CWE | Default Max Severity |
| :--- | :--- | :--- | :--- |
| `PP-001` | Missing Origin Validation | CWE-345 / CWE-940 | `critical` |
| `PP-002` | Weak Substring / Prefix / Suffix Origin Check | CWE-346 | `high` |
| `PP-003` | Flawed Regular Expression Origin Guard | CWE-185 | `high` |
| `PP-004` | Null-Origin / Sandboxed Origin Pitfall | CWE-346 | `high` / `medium` |
| `PP-005` | Control-Flow Bypass / Ineffective Guard | CWE-345 | `critical` / `high` |
| `PP-006` | Wildcard Outgoing `targetOrigin: "*"` With Sensitive Payload | CWE-200 | `high` |
| `PP-007` | Unvalidated `event.source` Reply / Trust | CWE-345 | `high` |

---

## Phased Gates

1. **Phase 0 — Workspace Bootstrap:** Root workspace config, `PLAN.md`, `ARCHITECTURE.md`, `pnpm install` clean, `.d.ts` inspection of external SDKs.
2. **Phase 1 — `@postprobe/core`:** Pure-TS AST engine (`PP-001`–`PP-007`, scope/sink/helper/schema/reachability/noise, SARIF/Markdown/fix/test-stub) + >=40 unit tests + zero Node/DOM deps in `dist/`.
3. **Phase 2 — `@postprobe/cli`:** `@babel/parser` TS/JSX adapter, parallel runner, CLI flags, SARIF 2.1.0 output, `action.yml`, CLI tests.
4. **Phase 3 — `benchmarks/`:** `vuln-app` (8 vulnerable cases) & `hardened-app` (8 hardened baselines), `docker-compose.yml`, CLI verification asserting **8/8 TP, 0/8 FP**.
5. **Phase 4 — `@postprobe/extension`:** WXT Chrome + Firefox MV3 build, `<15KB` zero-dep `MAIN`-world hook, `ISOLATED` bridge, `background.ts` session persistence & `webRequest` header reachability, 3-pane DevTools React/Tailwind UI, popup, Playwright E2E proving **8/8 TP, 0/8 FP, 0 page errors**.
6. **Phase 5 — `@postprobe/caido-plugin`:** Backend SQLite storage, RPC ingest, `sdk.requests` bundle & source-map helper enrichment, `sdk.findings` promotion, Vue 3 UI, unit tests, `.zip` build.
7. **Phase 6 — CI/CD & OSS Docs:** `.github/workflows/ci.yml`, `postprobe-example.yml`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, full monorepo `typecheck && lint && test && build`.
