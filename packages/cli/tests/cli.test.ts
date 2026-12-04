import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runScan, scanFileSource } from '../src/index.js';

const tempDirs: string[] = [];

async function makeTempRepo(): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'postprobe-cli-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe('@postprobe/cli TS/TSX/JSX adapter', () => {
  it('scans TSX component with TypeScript type assertions and detects PP-002', () => {
    const tsx = `
      import React, { useEffect } from 'react';
      interface Payload { html: string }
      export function Widget() {
        useEffect(() => {
          const handler = (event: MessageEvent<Payload>) => {
            if (!event.origin.startsWith('https://trusted.example')) return;
            const el = document.getElementById('box')!;
            el.innerHTML = (event.data as Payload).html;
          };
          window.addEventListener('message', handler);
          return () => window.removeEventListener('message', handler);
        }, []);
        return <div id="box" />;
      }
    `;
    const res = scanFileSource(tsx, 'src/Widget.tsx');
    expect(res.listenersAnalyzed).toBe(1);
    expect(res.findings.map((f) => f.ruleId)).toContain('PP-002');
    expect(res.findings[0]?.evidence.filePath).toBe('src/Widget.tsx');
  });

  it('produces 0 false positives on hardened TypeScript listener with Set allowlist', () => {
    const ts = `
      const ALLOWED = new Set<string>(['https://app.example.com']);
      export function mountListener(): void {
        window.addEventListener('message', (e: MessageEvent) => {
          if (!ALLOWED.has(e.origin)) return;
          document.body.innerHTML = (e.data as { html: string }).html;
        });
      }
    `;
    const res = scanFileSource(ts, 'src/safe.ts');
    expect(res.listenersAnalyzed).toBe(1);
    expect(res.findings).toHaveLength(0);
  });

  it('resolves vulnerable ClassProperty arrow handlers, bound ClassMethods, and module identifiers', () => {
    const tsClassProp = `
      class FrameHost {
        private onWindowMessage = (e: MessageEvent) => {
          document.getElementById('out')!.innerHTML = e.data.html;
        };
        private onWeakOrigin = (e: MessageEvent) => {
          if (!e.origin.startsWith('https://trusted.example')) return;
          eval(e.data.cmd);
        };
        mount() {
          window.addEventListener('message', this.onWindowMessage);
          window.addEventListener('message', this.onWeakOrigin);
        }
      }
    `;
    const r1 = scanFileSource(tsClassProp, 'src/FrameHost.ts');
    expect(r1.listenersAnalyzed).toBe(2);
    expect(r1.findings.map((f) => f.ruleId)).toContain('PP-001');
    expect(r1.findings.map((f) => f.ruleId)).toContain('PP-002');

    const tsBoundMethod = `
      class PopupReceiver {
        handleMessage(e: MessageEvent) {
          location.href = e.data.nextUrl;
        }
        start() {
          window.addEventListener('message', this.handleMessage.bind(this));
        }
      }
    `;
    const r2 = scanFileSource(tsBoundMethod, 'src/PopupReceiver.ts');
    expect(r2.listenersAnalyzed).toBe(1);
    expect(r2.findings.map((f) => f.ruleId)).toContain('PP-001');

    const tsIdentifierRef = `
      const handleMsg = (e: MessageEvent) => {
        localStorage.setItem('k', e.data.v);
      };
      window.addEventListener('message', handleMsg);
    `;
    const r3 = scanFileSource(tsIdentifierRef, 'src/ident.ts');
    expect(r3.listenersAnalyzed).toBe(1);
    expect(r3.findings.map((f) => f.ruleId)).toContain('PP-001');
  });

  it('produces 0 FP on hardened ClassProperty calling strict this.isAllowedOrigin(e.origin)', () => {
    const ALLOWED = `
      const ALLOWED = new Set<string>(['https://trusted.example']);
      export class SafeBridge {
        private isAllowedOrigin = (o: string): boolean => ALLOWED.has(o);
        private onWindowMessage = (e: MessageEvent) => {
          if (!this.isAllowedOrigin(e.origin)) return;
          document.body.innerHTML = e.data.html;
        };
        init() {
          window.addEventListener('message', this.onWindowMessage);
        }
      }
    `;
    const res = scanFileSource(ALLOWED, 'src/SafeBridge.ts');
    expect(res.listenersAnalyzed).toBe(1);
    expect(res.findings).toHaveLength(0);
  });
});

describe('@postprobe/cli runner, SARIF, fail-on, and emit-tests', () => {
  it('scans repository, writes valid SARIF 2.1.0, emits Vitest stubs, and enforces fail-on', async () => {
    const repo = await makeTempRepo();
    await writeFile(
      path.join(repo, 'vuln.ts'),
      `
      window.addEventListener('message', (e: MessageEvent) => {
        eval(e.data.code);
      });
      `,
      'utf8'
    );
    await writeFile(
      path.join(repo, 'safe.ts'),
      `
      const ALLOW = ['https://trusted.example'];
      window.addEventListener('message', (e: MessageEvent) => {
        if (!ALLOW.includes(e.origin)) return;
        document.body.innerHTML = e.data.html;
      });
      `,
      'utf8'
    );

    const sarifOut = path.join(repo, 'out', 'postprobe.sarif');
    const testsDir = path.join(repo, 'generated-tests');

    const summary = await runScan({
      targetPath: repo,
      format: 'sarif',
      outputFile: sarifOut,
      failOn: 'critical',
      emitTestsDir: testsDir,
    });

    expect(summary.filesScanned).toBe(2);
    expect(summary.listenersAnalyzed).toBe(2);
    expect(summary.findings).toHaveLength(1);
    expect(summary.findings[0]?.ruleId).toBe('PP-001');
    expect(summary.shouldFail).toBe(true);
    expect(summary.emittedTestFiles).toHaveLength(1);

    const sarifJson = JSON.parse(await readFile(sarifOut, 'utf8')) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
    };
    expect(sarifJson.version).toBe('2.1.0');
    expect(sarifJson.runs[0]?.tool.driver.name).toBe('PostProbe');
    expect(sarifJson.runs[0]?.results[0]?.ruleId).toBe('PP-001');

    const stubContent = await readFile(summary.emittedTestFiles[0]!, 'utf8');
    expect(stubContent).toContain("from 'vitest'");
  });

  it('returns shouldFail: false when findings are below --fail-on threshold', async () => {
    const repo = await makeTempRepo();
    await writeFile(
      path.join(repo, 'low.js'),
      `
      window.addEventListener('message', (e) => {
        if (e.origin !== window.origin) return;
        document.body.innerHTML = e.data;
      });
      `,
      'utf8'
    );

    const summary = await runScan({
      targetPath: repo,
      format: 'markdown',
      failOn: 'high',
    });

    expect(summary.findings.length).toBe(1);
    expect(summary.findings[0]?.severity).toBe('low');
    expect(summary.shouldFail).toBe(false);
    expect(summary.formattedOutput).toContain('PP-004');
  });
});
