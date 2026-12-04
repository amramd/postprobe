import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseProgram, walkAst } from '@postprobe/core';
import type { SDK } from 'caido:plugin';
import type { Database } from 'sqlite';
import { init, type API } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const COMPILED_BACKEND_JS = path.resolve(__dirname, '../dist/index.js');

function createMockDb(): Database {
  const listeners = new Map<string, Record<string, unknown>>();
  const findings = new Map<string, Record<string, unknown>>();
  const outgoing = new Map<string, Record<string, unknown>>();

  const db = {
    async exec(_sql: string) {
      // Schema initialized
    },
    async prepare(sql: string) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      return {
        async run(...params: unknown[]) {
          if (normalized.startsWith('INSERT INTO listeners')) {
            const id = String(params[0]);
            const existing = listeners.get(id);
            listeners.set(id, {
              id,
              project_id: params[1],
              frame_url: params[2],
              origin: params[3],
              script_url: params[4],
              registration_type: params[5],
              is_bound_recovered: params[6],
              unwrapped_from: params[7],
              helper_resolved: params[8],
              is_noise: params[9],
              noise_vendor: params[10],
              source_code: params[11],
              headers_json: params[12] ?? existing?.headers_json ?? null,
              analysis_json: params[13],
              findings_count: params[14],
              max_severity: params[15],
              promoted: existing?.promoted ?? 0,
              captured_at: params[16],
            });
            return { changes: 1, lastInsertRowid: 1 };
          }
          if (normalized.startsWith('DELETE FROM findings WHERE listener_id')) {
            const lid = String(params[0]);
            for (const [k, v] of findings.entries()) {
              if (v.listener_id === lid) findings.delete(k);
            }
            return { changes: 1, lastInsertRowid: 0 };
          }
          if (normalized.startsWith('INSERT INTO findings')) {
            const id = String(params[0]);
            findings.set(id, {
              id,
              listener_id: params[1],
              project_id: params[2],
              rule_id: params[3],
              severity: params[4],
              title: params[5],
              cwe: params[6],
              finding_json: params[7],
              created_at: params[8],
            });
            return { changes: 1, lastInsertRowid: 1 };
          }
          if (normalized.startsWith('INSERT INTO outgoing_messages')) {
            const id = String(params[0]);
            outgoing.set(id, {
              id,
              project_id: params[1],
              frame_url: params[2],
              source_origin: params[3],
              target_origin: params[4],
              outgoing_json: params[5],
              findings_json: params[6],
              captured_at: params[7],
            });
            return { changes: 1, lastInsertRowid: 1 };
          }
          if (normalized.startsWith('UPDATE listeners SET promoted = 1')) {
            const row = listeners.get(String(params[0]));
            if (row) row.promoted = 1;
            return { changes: row ? 1 : 0, lastInsertRowid: 0 };
          }
          if (normalized.startsWith('DELETE FROM findings WHERE project_id')) {
            const pid = String(params[0]);
            for (const [k, v] of findings.entries()) if (v.project_id === pid) findings.delete(k);
            return { changes: 1, lastInsertRowid: 0 };
          }
          if (normalized.startsWith('DELETE FROM listeners WHERE project_id')) {
            const pid = String(params[0]);
            for (const [k, v] of listeners.entries()) if (v.project_id === pid) listeners.delete(k);
            return { changes: 1, lastInsertRowid: 0 };
          }
          if (normalized.startsWith('DELETE FROM outgoing_messages WHERE project_id')) {
            const pid = String(params[0]);
            for (const [k, v] of outgoing.entries()) if (v.project_id === pid) outgoing.delete(k);
            return { changes: 1, lastInsertRowid: 0 };
          }
          return { changes: 0, lastInsertRowid: 0 };
        },
        async all<T>(...params: unknown[]): Promise<T[]> {
          if (normalized.includes('FROM listeners WHERE project_id')) {
            const pid = String(params[0]);
            return [...listeners.values()]
              .filter((r) => r.project_id === pid)
              .sort((a, b) => Number(b.captured_at) - Number(a.captured_at)) as T[];
          }
          return [];
        },
        async get<T>(...params: unknown[]): Promise<T | undefined> {
          if (normalized.includes('FROM listeners WHERE id')) {
            return listeners.get(String(params[0])) as T | undefined;
          }
          return undefined;
        },
      };
    },
  };

  return db as unknown as Database;
}

function createMockSdk(cachedRequests: Array<{ url: string; body: string }>) {
  const db = createMockDb();
  const registered = new Map<string, (...args: unknown[]) => unknown>();
  const createdFindings: Array<Record<string, unknown>> = [];
  const dedupeSet = new Set<string>();
  const kvStore = new Map<string, unknown>();
  let interceptReqCb: ((sdk: SDK<API>, req: unknown) => Promise<void> | void) | undefined;

  const mockRequests = cachedRequests.map((entry, idx) => ({
    cursor: String(idx),
    request: {
      getId: () => String(idx + 1),
      getUrl: () => entry.url,
      getHost: () => new URL(entry.url).host,
      getPath: () => new URL(entry.url).pathname,
    },
    response: {
      getBody: () => ({ toText: () => entry.body }),
    },
  }));

  const sdk = {
    meta: {
      db: async () => db,
    },
    kv: {
      get: async (key: string) => kvStore.get(key),
      set: async (key: string, val: unknown) => {
        kvStore.set(key, val);
      },
    },
    projects: {
      getCurrent: async () => ({ getId: () => 'proj-1' }),
    },
    requests: {
      query: () => ({
        descending: () => ({
          first: () => ({
            execute: async () => ({ items: mockRequests }),
          }),
        }),
      }),
    },
    findings: {
      exists: async (key: string) => dedupeSet.has(key),
      create: async (spec: Record<string, unknown>) => {
        if (typeof spec.dedupeKey === 'string') {
          dedupeSet.add(spec.dedupeKey);
        }
        createdFindings.push(spec);
        return { getId: () => String(createdFindings.length) };
      },
    },
    events: {
      onInterceptRequest: (cb: (sdk: SDK<API>, req: unknown) => Promise<void> | void) => {
        interceptReqCb = cb;
      },
      onInterceptResponse: () => {},
    },
    api: {
      register: (name: string, cb: (...args: unknown[]) => unknown) => {
        registered.set(name, cb);
      },
    },
  };

  return {
    sdk: sdk as unknown as SDK<API>,
    createdFindings,
    triggerInterceptRequest: async (req: {
      method: string;
      host: string;
      path: string;
      headers: Record<string, string[]>;
      body: string;
    }) => {
      if (!interceptReqCb) throw new Error('onInterceptRequest not registered');
      await interceptReqCb(sdk as unknown as SDK<API>, {
        getMethod: () => req.method,
        getHost: () => req.host,
        getPath: () => req.path,
        getHeader: (name: string) => req.headers[name.toLowerCase()],
        getBody: () => ({ toText: () => req.body }),
      });
    },
    callRpc: async <T>(name: string, ...args: unknown[]): Promise<T> => {
      const fn = registered.get(name);
      if (!fn) throw new Error(`RPC ${name} not registered`);
      return (await fn(sdk, ...args)) as T;
    },
  };
}

describe('@postprobe/caido-backend', () => {
  it('enriches ingested listeners with cached JS bundle + source map and promotes deduplicated findings', async () => {
    const bundleCode = `
      function isTrustedOrigin(origin) {
        return origin.includes('trusted.example');
      }
      window.addEventListener('message', function(e) {
        if (!isTrustedOrigin(e.origin)) return;
        document.body.innerHTML = e.data.html;
      });
      ${'//# sourceMappingURL='}app.bundle.js.map
    `;
    const sourceMap = JSON.stringify({
      version: 3,
      sources: ['src/App.tsx'],
      names: ['isTrustedOrigin'],
      mappings: 'AAAA',
    });

    const { sdk, createdFindings, callRpc } = createMockSdk([
      { url: 'https://app.example/assets/app.bundle.js', body: bundleCode },
      { url: 'https://app.example/assets/app.bundle.js.map', body: sourceMap },
    ]);

    await init(sdk);

    const ingestRes = await callRpc<{ ingestedListeners: number }>('ingestBatch', {
      listeners: [
        {
          listener: {
            id: 'lst-1',
            frameId: 0,
            frameUrl: 'https://app.example/dashboard',
            origin: 'https://app.example',
            registrationType: 'addEventListener',
            sourceCode: `function(e) { if (!isTrustedOrigin(e.origin)) return; document.body.innerHTML = e.data.html; }`,
            isBoundRecovered: true,
            scriptUrl: 'https://app.example/assets/app.bundle.js',
            line: 1,
            column: 0,
            stackTrace: [],
            capturedAt: Date.now(),
          },
        },
      ],
    });

    expect(ingestRes.ingestedListeners).toBe(1);

    const list = await callRpc<
      Array<{
        id: string;
        helperResolved: boolean;
        analysis: { findings: Array<{ ruleId: string }>; originalLocation?: { source: string } };
      }>
    >('listListeners');
    expect(list).toHaveLength(1);
    expect(list[0]?.helperResolved).toBe(true);
    expect(list[0]?.analysis.findings.some((f) => f.ruleId === 'PP-002')).toBe(true);
    expect(list[0]?.analysis.originalLocation?.source).toBe('src/App.tsx');

    const promo1 = await callRpc<{ promotedCount: number; skippedDuplicates: number }>('promoteFinding', 'lst-1');
    expect(promo1.promotedCount).toBe(1);
    expect(promo1.skippedDuplicates).toBe(0);
    expect(createdFindings).toHaveLength(1);

    const promo2 = await callRpc<{ promotedCount: number; skippedDuplicates: number }>('promoteFinding', 'lst-1');
    expect(promo2.promotedCount).toBe(0);
    expect(promo2.skippedDuplicates).toBe(1);
    expect(createdFindings).toHaveLength(1);

    const stats = await callRpc<{ totalListeners: number; helperResolvedCount: number }>('getStats');
    expect(stats.totalListeners).toBe(1);
    expect(stats.helperResolvedCount).toBe(1);
  });

  it('produces 0 findings when cached JS bundle helper uses strict Set allowlist', async () => {
    const safeBundle = `
      const ALLOWED = new Set(['https://trusted.example']);
      function isTrustedOrigin(o) { return ALLOWED.has(o); }
    `;
    const { sdk, callRpc } = createMockSdk([
      { url: 'https://safe.example/main.js', body: safeBundle },
    ]);
    await init(sdk);

    await callRpc('ingestBatch', {
      listeners: [
        {
          listener: {
            id: 'lst-safe',
            frameId: 0,
            frameUrl: 'https://safe.example/',
            origin: 'https://safe.example',
            registrationType: 'addEventListener',
            sourceCode: `function(e) { if (!isTrustedOrigin(e.origin)) return; document.body.innerHTML = e.data.html; }`,
            isBoundRecovered: false,
            scriptUrl: 'https://safe.example/main.js',
            stackTrace: [],
            capturedAt: Date.now(),
          },
        },
      ],
    });

    const list = await callRpc<Array<{ helperResolved: boolean; findingsCount: number }>>('listListeners');
    expect(list[0]?.helperResolved).toBe(true);
    expect(list[0]?.findingsCount).toBe(0);
  });

  it('ingests batches via Caido proxy sentinel POST http://postprobe.caido.local/ingest with token verification', async () => {
    const { sdk, callRpc, triggerInterceptRequest } = createMockSdk([]);
    await init(sdk);

    await callRpc('setIngestConfig', {
      sentinelHost: 'postprobe.caido.local',
      sentinelPath: '/ingest',
      ingestToken: 'secret-bridge-token',
    });

    const payload = JSON.stringify({
      listeners: [
        {
          listener: {
            id: 'sentinel-1',
            frameId: 0,
            frameUrl: 'https://target.example',
            origin: 'https://target.example',
            registrationType: 'addEventListener',
            sourceCode: 'function(e) { eval(e.data.cmd); }',
            isBoundRecovered: false,
            stackTrace: [],
            capturedAt: Date.now(),
          },
        },
      ],
    });

    // Wrong token -> rejected
    await triggerInterceptRequest({
      method: 'POST',
      host: 'postprobe.caido.local',
      path: '/ingest',
      headers: { 'x-postprobe-token': ['wrong-token'] },
      body: payload,
    });
    expect(await callRpc<unknown[]>('listListeners')).toHaveLength(0);

    // Non-sentinel host -> ignored
    await triggerInterceptRequest({
      method: 'POST',
      host: 'other.example.com',
      path: '/ingest',
      headers: { 'x-postprobe-token': ['secret-bridge-token'] },
      body: payload,
    });
    expect(await callRpc<unknown[]>('listListeners')).toHaveLength(0);

    // Valid sentinel host + token -> ingested
    await triggerInterceptRequest({
      method: 'POST',
      host: 'postprobe.caido.local',
      path: '/ingest',
      headers: { 'x-postprobe-token': ['secret-bridge-token'] },
      body: payload,
    });
    const list = await callRpc<Array<{ id: string; findingsCount: number }>>('listListeners');
    expect(list).toHaveLength(1);
    expect(list[0]?.id).toBe('sentinel-1');
    expect(list[0]?.findingsCount).toBe(1);
  });

  it('compiles backend bundle with zero forbidden QuickJS globals (new URL, require, process, Buffer, window, document)', () => {
    expect(existsSync(COMPILED_BACKEND_JS)).toBe(true);
    const code = readFileSync(COMPILED_BACKEND_JS, 'utf8');
    const ast = parseProgram(code);

    const violations: string[] = [];
    walkAst(ast, (node) => {
      if (node.type === 'NewExpression' && node.callee.type === 'Identifier' && node.callee.name === 'URL') {
        violations.push('new URL(...)');
      }
      if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'require') {
        violations.push('require(...)');
      }
      if (node.type === 'MemberExpression' && node.object.type === 'Identifier') {
        const obj = node.object.name;
        if (obj === 'process' || obj === 'Buffer' || obj === 'window' || obj === 'document') {
          violations.push(`${obj}.*`);
        }
      }
    });

    expect(violations).toEqual([]);
  });
});
