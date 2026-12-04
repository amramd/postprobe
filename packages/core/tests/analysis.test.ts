import { describe, expect, it } from 'vitest';
import {
  analyzeBundle,
  analyzeHeaders,
  analyzeListener,
  classifyNoise,
  extractInlineSourceMap,
  generateFix,
  generateTestStub,
  resolveOriginalPosition,
  toMarkdownReport,
  toSarif,
} from '../src/index.js';

describe('Helper Resolver, Bundle Analyzer & Source Maps', () => {
  it('resolves external weak origin helper and marks helperResolved: true', () => {
    const bundle = `
      function isTrustedOrigin(o) {
        return o.includes('trusted.local');
      }
      window.addEventListener('message', function(e) {
        if (!isTrustedOrigin(e.origin)) return;
        document.body.innerHTML = e.data.html;
      });
    `;
    const res = analyzeBundle(bundle, { filePath: 'bundle.js' });
    expect(res.listenersAnalyzed).toBe(1);
    const f = res.findings.find((item) => item.ruleId === 'PP-002');
    expect(f).toBeDefined();
    expect(f?.helperResolved).toBe(true);
    expect(res.findings.some((item) => item.ruleId === 'PP-001')).toBe(false);
  });

  it('suppresses PP-001 when external helper uses strict Set allowlist', () => {
    const bundle = `
      const ALLOWED = new Set(['https://trusted.local']);
      const isTrustedOrigin = (origin) => ALLOWED.has(origin);
      function onMsg(e) {
        if (!isTrustedOrigin(e.origin)) return;
        document.body.innerHTML = e.data.html;
      }
      window.addEventListener('message', onMsg.bind(window));
    `;
    const res = analyzeBundle(bundle, { filePath: 'hardened.js' });
    expect(res.listenersAnalyzed).toBe(1);
    expect(res.findings).toHaveLength(0);
  });

  it('resolves multi-argument object-method helper AuthUtils.isValidOrigin(cfg, e.origin)', () => {
    const strictBundle = `
      const ALLOWED = new Set(['https://trusted.local']);
      const AuthUtils = {
        isValidOrigin(cfg, origin) {
          return ALLOWED.has(origin);
        }
      };
      window.addEventListener('message', (e) => {
        if (!AuthUtils.isValidOrigin({ strict: true }, e.origin)) return;
        document.body.innerHTML = e.data.html;
      });
    `;
    const strictRes = analyzeBundle(strictBundle, { filePath: 'auth-strict.js' });
    expect(strictRes.findings).toHaveLength(0);

    const weakBundle = `
      const AuthUtils = {
        isValidOrigin(cfg, origin) {
          return origin.endsWith(cfg.domain);
        }
      };
      window.addEventListener('message', (e) => {
        if (!AuthUtils.isValidOrigin({ domain: 'trusted.local' }, e.origin)) return;
        document.body.innerHTML = e.data.html;
      });
    `;
    const weakRes = analyzeBundle(weakBundle, { filePath: 'auth-weak.js' });
    expect(weakRes.findings.some((f) => f.ruleId === 'PP-002' && f.helperResolved)).toBe(true);
    expect(weakRes.findings.some((f) => f.ruleId === 'PP-001')).toBe(false);
  });

  it('resolves runtime listener against bundleSource and inline source map', () => {
    const rawMap = JSON.stringify({
      version: 3,
      sources: ['src/widget.ts'],
      names: ['onMessage'],
      mappings: 'AAAA',
    });
    const b64 = Buffer.from(rawMap, 'utf8').toString('base64');
    const bundle = `
      function checkOrigin(o) { return o.startsWith('https://app.example'); }
      //# sourceMappingURL=data:application/json;base64,${b64}
    `;
    const extracted = extractInlineSourceMap(bundle);
    expect(extracted).toBeDefined();
    const pos = resolveOriginalPosition(extracted!, 1, 0);
    expect(pos?.source).toBe('src/widget.ts');

    const listenerRes = analyzeListener(
      {
        id: 'l-1',
        frameId: 0,
        frameUrl: 'https://app.example',
        origin: 'https://app.example',
        registrationType: 'addEventListener',
        sourceCode: `function(e) { if (!checkOrigin(e.origin)) return; eval(e.data); }`,
        isBoundRecovered: true,
        line: 1,
        column: 0,
        stackTrace: [],
        capturedAt: Date.now(),
      },
      { bundleSource: bundle }
    );
    expect(listenerRes.helperResolved).toBe(true);
    expect(listenerRes.findings.some((f) => f.ruleId === 'PP-002')).toBe(true);
    expect(listenerRes.originalLocation?.source).toBe('src/widget.ts');
  });
});

describe('Schema Extraction, Reachability & Noise Classification', () => {
  it('extracts JSON.parse requirement, branches, nested properties, and TS interface', () => {
    const src = `(e) => {
      const msg = JSON.parse(e.data);
      if (typeof msg.height === 'number') {
        console.log(msg.height);
      }
      switch (msg.type) {
        case 'render':
          document.body.innerHTML = msg.payload.html;
          break;
        case 'ping':
          break;
      }
    }`;
    const res = analyzeListener(src);
    expect(res.schema.requiresJsonParse).toBe(true);
    expect(res.schema.branches).toContain('type === "render"');
    expect(res.schema.branches).toContain('type === "ping"');
    expect(res.schema.properties.height?.type).toBe('number');
    expect(res.schema.properties.payload?.nested?.properties.html).toBeDefined();
    expect(res.schema.typescriptInterface).toContain('export interface PostMessagePayload');
  });

  it('computes HeaderReachability accurately (CSP overrides XFO)', () => {
    const r1 = analyzeHeaders({
      xFrameOptions: 'SAMEORIGIN',
      contentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'",
      crossOriginOpenerPolicy: 'same-origin',
    });
    expect(r1.frameable).toBe('no');
    expect(r1.popupReachable).toBe('isolated');
    expect(r1.riskMultiplier).toBe('low');

    const r2 = analyzeHeaders({ xFrameOptions: 'SAMEORIGIN' });
    expect(r2.frameable).toBe('same-origin');
    expect(r2.popupReachable).toBe('yes');
    expect(r2.riskMultiplier).toBe('medium');
  });

  it('fingerprints known-benign third-party SDK noise', () => {
    expect(classifyNoise('function(e){}', 'https://js.stripe.com/v3/').isNoise).toBe(true);
    expect(classifyNoise('if (e.data === "vite:beforeUpdate") {}').vendor).toBe('Vite HMR');
    expect(classifyNoise('function(e){ document.body.innerHTML = e.data; }', 'https://app.example/main.js').isNoise).toBe(false);
  });
});

describe('Remediation: SARIF 2.1.0, Markdown, Fix & Test Stub', () => {
  it('emits valid SARIF 2.1.0, Markdown report, fix patch, and Vitest test stub', () => {
    const res = analyzeListener(
      `(e) => { if (!e.origin.startsWith('https://app.example')) return; document.body.innerHTML = e.data.html; }`,
      { filePath: 'src/listener.ts' }
    );
    expect(res.findings.length).toBeGreaterThan(0);

    const sarif = toSarif(res.findings) as {
      version: string;
      runs: Array<{ tool: { driver: { rules: unknown[] } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.rules.length).toBeGreaterThan(0);
    expect(sarif.runs[0]?.results.length).toBe(res.findings.length);

    const md = toMarkdownReport(res.findings);
    expect(md).toContain('PP-002');
    expect(md).toContain('ALLOWED_ORIGINS');

    const fix = generateFix({ ruleId: 'PP-001', allowedOriginHint: 'https://app.example' });
    expect(fix.patchedCode).toContain('new Set');

    const stub = generateTestStub(res.findings[0]!);
    expect(stub).toContain("from 'vitest'");
    expect(stub).toContain('MessageEvent');
  });
});
