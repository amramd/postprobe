import { existsSync, readdirSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runScan } from '@postprobe/cli';
import {
  analyzeBundle,
  type ListenerAnalysisResult,
  type OutgoingAnalysisResult,
} from '@postprobe/core';
import { startVulnServer, VULN_ROUTES } from './vuln-app/server.mjs';
import { startHardenedServer, HARDENED_ROUTES } from './hardened-app/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VULN_CASES_DIR = path.join(__dirname, 'vuln-app', 'public');
const HARDENED_CASES_DIR = path.join(__dirname, 'hardened-app', 'public');
const EXTENSION_OUT_DIR = path.resolve(__dirname, '../packages/extension/.output/chrome-mv3');

const EXPECTED_VULN_CASES: Array<{ file: string; ruleId: string }> = [
  { file: 'case1.js', ruleId: 'PP-001' },
  { file: 'case2.js', ruleId: 'PP-002' },
  { file: 'case3.js', ruleId: 'PP-003' },
  { file: 'case4.js', ruleId: 'PP-003' },
  { file: 'case5.js', ruleId: 'PP-004' },
  { file: 'case6.js', ruleId: 'PP-005' },
  { file: 'case7.js', ruleId: 'PP-006' },
  { file: 'case8.js', ruleId: 'PP-002' },
  { file: 'case9.js', ruleId: 'PP-007' },
];

function resolveChromiumExecutable(): string | undefined {
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && existsSync(defaultPath)) return defaultPath;
  } catch {
    // Fallback below
  }
  const cacheDir = path.join(homedir(), '.cache', 'ms-playwright');
  if (existsSync(cacheDir)) {
    const dirs = readdirSync(cacheDir)
      .filter((d) => d.startsWith('chromium-'))
      .sort()
      .reverse();
    for (const d of dirs) {
      const candidate = path.join(cacheDir, d, 'chrome-linux64', 'chrome');
      if (existsSync(candidate)) return candidate;
    }
  }
  for (const sysPath of ['/usr/bin/chromium-browser', '/usr/bin/google-chrome']) {
    if (existsSync(sysPath)) return sysPath;
  }
  return undefined;
}

describe('PostProbe CLI Benchmark Suite (9/9 TP, 0/9 FP)', () => {
  it('detects all 9/9 true-positive vulnerabilities in vuln-app', async () => {
    const summary = await runScan({
      targetPath: VULN_CASES_DIR,
      format: 'json',
    });

    expect(summary.filesScanned).toBe(9);

    for (const expected of EXPECTED_VULN_CASES) {
      const matched = summary.findings.filter(
        (f) => f.evidence.filePath?.endsWith(expected.file) && f.ruleId === expected.ruleId
      );
      expect(
        matched.length,
        `Expected ${expected.ruleId} in ${expected.file}`
      ).toBeGreaterThanOrEqual(1);
    }

    const case8 = summary.findings.find(
      (f) => f.evidence.filePath?.endsWith('case8.js') && f.ruleId === 'PP-002'
    );
    expect(case8?.helperResolved).toBe(true);
  });

  it('produces 0/9 false positives across hardened-app', async () => {
    const summary = await runScan({
      targetPath: HARDENED_CASES_DIR,
      format: 'json',
    });

    expect(summary.filesScanned).toBe(9);
    expect(summary.findings).toHaveLength(0);
  });

  it('detects mangled minified bundle with arrow helper, destructuring, and .bind(this)', () => {
    const minified = `(()=>{const a=o=>o.includes("trusted.local");const b={x:1,h({origin:o,data:d}){a(o)&&(document.getElementById("output").innerHTML=d.html)}};window.addEventListener("message",b.h.bind(b));})();`;
    const res = analyzeBundle(minified, { filePath: 'minified-bundle.js' });
    expect(res.listenersAnalyzed).toBe(1);
    expect(res.findings.some((f) => f.ruleId === 'PP-002' && f.helperResolved)).toBe(true);
  });
});

describe.skipIf(!existsSync(path.join(EXTENSION_OUT_DIR, 'manifest.json')))(
  'PostProbe MV3 Extension Benchmark Suite (9/9 TP, 0/9 FP + Minified Bundle)',
  () => {
    let vulnServer: Awaited<ReturnType<typeof startVulnServer>>;
    let hardenedServer: Awaited<ReturnType<typeof startHardenedServer>>;
    let userDataDir: string;

    beforeAll(async () => {
      vulnServer = await startVulnServer(0);
      hardenedServer = await startHardenedServer(0);
      userDataDir = await mkdtemp(path.join(tmpdir(), 'postprobe-bench-pw-'));
    });

    afterAll(async () => {
      await Promise.all([
        vulnServer?.close(),
        hardenedServer?.close(),
        userDataDir ? rm(userDataDir, { recursive: true, force: true }) : Promise.resolve(),
      ]);
    });

    it('detects all 9/9 TP, minified bundle, and 0/9 FP in headless Chromium with built MV3 extension', async () => {
      const executablePath = resolveChromiumExecutable();
      const context = await chromium.launchPersistentContext(userDataDir, {
        ...(executablePath ? { executablePath } : { channel: 'chromium' }),
        headless: true,
        args: [
          '--headless=new',
          '--no-sandbox',
          `--disable-extensions-except=${EXTENSION_OUT_DIR}`,
          `--load-extension=${EXTENSION_OUT_DIR}`,
        ],
      });

      try {
        let sw = context.serviceWorkers()[0];
        if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });

        const page = await context.newPage();
        const pageErrors: string[] = [];
        page.on('pageerror', (e) => pageErrors.push(e.message));

        interface TabDump {
          listeners: ListenerAnalysisResult[];
          outgoing: OutgoingAnalysisResult[];
          updatedAt: number;
        }

        const getLatestTab = async (): Promise<TabDump | undefined> => {
          return sw.evaluate(async () => {
            const g = globalThis as unknown as {
              chrome: {
                storage: { session: { get: (k: string) => Promise<Record<string, unknown>> } };
              };
            };
            const data = await g.chrome.storage.session.get('postprobe_tabs');
            const tabs = Object.values((data.postprobe_tabs ?? {}) as Record<string, TabDump>);
            return tabs.sort((a, b) => b.updatedAt - a.updatedAt)[0];
          });
        };

        const caseFindings = new Map<string, string[]>();
        for (const route of VULN_ROUTES) {
          await page.goto(`${vulnServer.url}/${route.slug}`, { waitUntil: 'networkidle' });
          await page.waitForTimeout(300);
          const tab = await getLatestTab();
          const rules = [
            ...(tab?.listeners.flatMap((l) => l.findings.map((f) => f.ruleId)) ?? []),
            ...(tab?.outgoing.flatMap((o) => o.findings.map((f) => f.ruleId)) ?? []),
          ];
          caseFindings.set(route.slug, rules);
        }

        expect(caseFindings.get('case-1-missing-origin')).toContain('PP-001');
        expect(caseFindings.get('case-2-startswith')).toContain('PP-002');
        expect(caseFindings.get('case-3-regex-dot-anchor')).toContain('PP-003');
        expect(caseFindings.get('case-4-regex-alternation')).toContain('PP-003');
        expect(caseFindings.get('case-5-null-origin')).toContain('PP-004');
        expect(caseFindings.get('case-6-control-flow')).toContain('PP-005');
        expect(caseFindings.get('case-7-wildcard-outgoing')).toContain('PP-006');
        expect(caseFindings.get('case-8-bound-and-helper')).toContain('PP-002');
        expect(caseFindings.get('case-9-source-reply')).toContain('PP-007');

        // Verify minified production bundle route
        await page.goto(`${vulnServer.url}/case-minified-prod`, { waitUntil: 'networkidle' });
        await page.waitForTimeout(300);
        const minTab = await getLatestTab();
        expect(
          minTab?.listeners.some(
            (l) =>
              l.listener?.isBoundRecovered &&
              l.helperResolved &&
              l.findings.some((f) => f.ruleId === 'PP-002')
          )
        ).toBe(true);

        let fpCount = 0;
        for (const route of HARDENED_ROUTES) {
          await page.goto(`${hardenedServer.url}/${route.slug}`, { waitUntil: 'networkidle' });
          await page.waitForTimeout(300);
          const tab = await getLatestTab();
          fpCount +=
            (tab?.listeners
              .filter((l) => !l.noise.isNoise)
              .reduce((acc, l) => acc + l.findings.length, 0) ?? 0) +
            (tab?.outgoing.reduce((acc, o) => acc + o.findings.length, 0) ?? 0);
        }

        expect(fpCount).toBe(0);
        expect(pageErrors).toHaveLength(0);
      } finally {
        await context.close();
      }
    });
  }
);
