# Security Policy

## Scope & Ethical Use

PostProbe is strictly a **defensive security auditing, static/dynamic analysis, visibility, and remediation platform** for cross-window messaging (`window.postMessage`, `MessagePort`, and iframe/popup boundaries). It inspects listener ASTs, validates origin-check soundness, traces tainted `event.data` flows to sinks, evaluates framing/opener HTTP headers, and generates strict-origin patches, SARIF 2.1.0 reports, and regression tests. It does **not** perform automated exploitation or payload weaponization.

Use PostProbe only on repositories and web applications you own or have explicit authorization to test.

## Reporting a Vulnerability

If you discover a security vulnerability in PostProbe itself (for example, an XSS issue in the DevTools/Caido UI, unsafe prototype hooking in `main-world.content.ts`, or a CLI path traversal bug):

1. **Do not** open a public GitHub issue with exploit details.
2. Report privately via GitHub Security Advisories (`Security` -> `Advisories` -> `Report a vulnerability`) or email `security@postprobe.dev`.
3. Include a minimal reproduction, affected package (`@postprobe/core`, `@postprobe/cli`, `@postprobe/extension`, or `@postprobe/caido-plugin`), and version.

We aim to acknowledge reports within 48 hours and publish fixes promptly.
