# Contributing to PostProbe

Thank you for contributing to PostProbe! Every contribution must preserve our core engineering standards: **true AST parsing, zero false positives on hardened baselines, and fail-open browser instrumentation**.

## Prerequisites

- Node.js `>= 20` (tested on Node 22 / 26 LTS)
- `pnpm >= 10`

## Development Setup

```bash
pnpm install
pnpm build
pnpm test
```

## Non-Negotiable Engineering Rules

1. **Zero Regex-on-JS / Regex-on-Regex:** Always use `acorn` / `@babel/parser` for JavaScript/TypeScript ASTs and `regexp-tree` for RegExp ASTs.
2. **Pure Core (`@postprobe/core`):** Never introduce DOM APIs or Node.js built-ins (`fs`, `path`, `process`, `Buffer`) into `packages/core/src`.
3. **Zero-False-Positive Tests:** Every new rule or edge-case fix must include both:
   - True-positive vulnerable fixture(s)
   - Hardened safe-baseline fixture(s) asserting `0` findings
4. **Main-World Hook Safety:** `packages/extension/entrypoints/main-world.content.ts` must have zero external dependencies, stay under 15KB minified, wrap hooks in fail-open `try/catch` blocks, and never hook `eval`, `Reflect.apply`, or global `Object.defineProperty`.

## Verification Before Opening a PR

Run the full monorepo gate locally:

```bash
pnpm typecheck && pnpm lint && pnpm test && pnpm build
```
