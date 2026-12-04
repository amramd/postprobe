import type { FindingRemediation, RuleId } from '../types.js';

export interface FixContext {
  ruleId: RuleId;
  allowedOriginHint?: string;
  sinkName?: string;
  helperName?: string;
}

export function generateFix(ctx: FixContext): FindingRemediation {
  const originHint = ctx.allowedOriginHint ?? 'https://trusted.example';

  switch (ctx.ruleId) {
    case 'PP-001':
      return {
        explanation:
          'Validate `event.origin` against an explicit allowlist `Set` before accessing `event.data` or invoking any sink, and return early on mismatch.',
        patchedCode: `const ALLOWED_ORIGINS = new Set<string>([${JSON.stringify(originHint)}]);

window.addEventListener('message', (event: MessageEvent) => {
  if (!ALLOWED_ORIGINS.has(event.origin)) {
    return;
  }
  // Safe to parse and handle event.data here
});`,
      };

    case 'PP-002':
      return {
        explanation:
          'Replace substring, prefix, or suffix checks (`includes`, `startsWith`, `endsWith`, `indexOf`) with exact `Set.has(event.origin)` allowlist lookup or strict `===` comparison against `new URL(event.origin).origin`.',
        patchedCode: `const ALLOWED_ORIGINS = new Set<string>([${JSON.stringify(originHint)}]);

if (!ALLOWED_ORIGINS.has(event.origin)) {
  return;
}`,
      };

    case 'PP-003':
      return {
        explanation:
          'Avoid unanchored, unescaped, or ungrouped RegExp origin checks. Prefer an explicit `Set<string>` allowlist; if dynamic subdomains are required, anchor both ends (`^` and `$`), escape every literal dot (`\\.`), and wrap alternations in a group.',
        patchedCode: `// Preferred: exact origin allowlist
const ALLOWED_ORIGINS = new Set<string>([${JSON.stringify(originHint)}]);
if (!ALLOWED_ORIGINS.has(event.origin)) {
  return;
}

// Or, if strict subdomain matching is required:
const TRUSTED_ORIGIN_RE = /^https:\\/\\/(?:app|admin)\\.trusted\\.example$/;
if (!TRUSTED_ORIGIN_RE.test(event.origin)) {
  return;
}`,
      };

    case 'PP-004':
      return {
        explanation:
          'Never trust the serialized `"null"` origin (produced by sandboxed iframes, `data:`, and `file:` documents), and explicitly reject `"null"` before comparing origins.',
        patchedCode: `if (event.origin === 'null' || event.origin !== window.location.origin) {
  return;
}`,
      };

    case 'PP-005':
      return {
        explanation:
          'Ensure every failed origin check terminates immediately with `return` or `throw`, and guard all branches that read `event.data`.',
        patchedCode: `const ALLOWED_ORIGINS = new Set<string>([${JSON.stringify(originHint)}]);

window.addEventListener('message', (event: MessageEvent) => {
  if (!ALLOWED_ORIGINS.has(event.origin)) {
    return; // Mandatory early termination
  }
  // All subsequent branches are protected
});`,
      };

    case 'PP-006':
      return {
        explanation:
          'Never pass wildcard `"*"` as `targetOrigin` when sending tokens, credentials, session state, or sensitive user data. Specify the exact expected recipient origin.',
        patchedCode: `const TARGET_ORIGIN = ${JSON.stringify(originHint)};
targetWindow.postMessage(payload, TARGET_ORIGIN);`,
      };

    case 'PP-007':
      return {
        explanation:
          'Validate `event.origin` against a strict allowlist before replying via `event.source.postMessage(...)`, and pass `event.origin` (or a known trusted origin) instead of `"*"`.',
        patchedCode: `const ALLOWED_ORIGINS = new Set<string>([${JSON.stringify(originHint)}]);
if (!ALLOWED_ORIGINS.has(event.origin)) {
  return;
}
event.source?.postMessage(responsePayload, event.origin);`,
      };
  }
}
