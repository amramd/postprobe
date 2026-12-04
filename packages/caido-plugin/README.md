# PostProbe Caido Plugin

Official Caido Desktop plugin for **PostProbe** — AST-driven `postMessage` auditing with cached JS bundle and source-map helper enrichment.

## Features

- **SQLite Project Persistence:** Stores captured listeners, outgoing wildcard messages, and findings per Caido project (`sdk.meta.db()`).
- **Bundle & Source-Map Enrichment:** Resolves external origin-validation helpers against Caido's HTTP request history (`sdk.requests`) and `.map` source maps.
- **Deduplicated Findings Promotion:** Promotes verified findings directly into Caido's Findings pane via `sdk.findings.create(...)`.
- **Vue 3 Workbench:** Searchable/filterable table, noise filtering, JSON import, remediation patches, and Markdown PoC export.
