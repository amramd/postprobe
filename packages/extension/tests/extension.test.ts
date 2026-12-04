import { existsSync, readdirSync } from 'node:fs';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startVulnServer, VULN_ROUTES } from '../../../benchmarks/vuln-app/server.mjs';
import { startHardenedServer, HARDENED_ROUTES } from '../../../benchmarks/hardened-app/server.mjs';
import type { TabSessionState } from '../src/shared/types';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_OUT_DIR = path.resolve(__dirname, '../.output/chrome-mv3');
const MAIN_WORLD_JS = path.join(EXTENSION_OUT_DIR, 'content-scripts', 'main-world.js');

describe('@postprobe/extension build invariants', () => {
  it('keeps main-world.content.ts compiled output under 15KB with zero external deps', async () => {
    const info = await stat(MAIN_WORLD_JS);
    expect(info.size).toBeGreaterThan(500);
    expect(info.size).toBeLessThan(15 * 1024);

    const code = await readFile(MAIN_WORLD_JS, 'utf8');
    expect(code).not.toContain('acorn');
    expect(code).not.toContain('regexp-tree');
    expect(code).not.toContain('Reflect.apply');
  });
});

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

describe('@postprobe/extension Playwright E2E against vuln-app & hardened-app', () => {
  let vulnServer: Awaited<ReturnType<typeof startVulnServer>>;
  let hardenedServer: Awaited<ReturnType<typeof startHardenedServer>>;
  let userDataDir: string;

  beforeAll(async () => {
    vulnServer = await startVulnServer(0);
    hardenedServer = await startHardenedServer(0);
    userDataDir = await mkdtemp(path.join(tmpdir(), 'postprobe-pw-'));
  });

  afterAll(async () => {
    await Promise.all([
      vulnServer?.close(),
      hardenedServer?.close(),
      userDataDir ? rm(userDataDir, { recursive: true, force: true }) : Promise.resolve(),
    ]);
  });

  it('captures 9/9 TP (including .bind recovery + helper resolution + PP-007) and 0/9 FP with 0 page errors', async () => {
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
      if (!sw) {
        sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
      }

      const page = await context.newPage();
      const pageErrors: string[] = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));

      const readAllSessionStates = async (): Promise<Record<string, TabSessionState>> => {
        return sw.evaluate(async () => {
          const data = await chrome.storage.session.get('postprobe_tabs');
          return (data.postprobe_tabs as Record<string, TabSessionState>) ?? {};
        });
      };

      const vulnObservedRules = new Set<string>();
      let case8BoundRecovered = false;
      let case8HelperResolved = false;

      for (const route of VULN_ROUTES) {
        await page.goto(`${vulnServer.url}/${route.slug}`, { waitUntil: 'networkidle' });
        // Give background worker time to fetch bundleSource & persist analysis to chrome.storage.session
        await page.waitForTimeout(350);

        const allTabs = await readAllSessionStates();
        const latestTab = Object.values(allTabs).sort((a, b) => b.updatedAt - a.updatedAt)[0];
        expect(latestTab, `Missing session state for ${route.slug}`).toBeDefined();

        for (const l of latestTab?.listeners ?? []) {
          for (const f of l.findings) {
            vulnObservedRules.add(f.ruleId);
          }
          if (route.slug === 'case-8-bound-and-helper') {
            if (l.listener?.isBoundRecovered) case8BoundRecovered = true;
            if (l.helperResolved) case8HelperResolved = true;
          }
        }
        for (const o of latestTab?.outgoing ?? []) {
          for (const f of o.findings) {
            vulnObservedRules.add(f.ruleId);
          }
        }
      }

      expect(vulnObservedRules.has('PP-001')).toBe(true);
      expect(vulnObservedRules.has('PP-002')).toBe(true);
      expect(vulnObservedRules.has('PP-003')).toBe(true);
      expect(vulnObservedRules.has('PP-004')).toBe(true);
      expect(vulnObservedRules.has('PP-005')).toBe(true);
      expect(vulnObservedRules.has('PP-006')).toBe(true);
      expect(vulnObservedRules.has('PP-007')).toBe(true);
      expect(case8BoundRecovered).toBe(true);
      expect(case8HelperResolved).toBe(true);

      let hardenedFindingCount = 0;
      let hardenedReachabilityVerified = false;

      for (const route of HARDENED_ROUTES) {
        await page.goto(`${hardenedServer.url}/${route.slug}`, { waitUntil: 'networkidle' });
        await page.waitForTimeout(350);

        const allTabs = await readAllSessionStates();
        const latestTab = Object.values(allTabs).sort((a, b) => b.updatedAt - a.updatedAt)[0];
        expect(latestTab, `Missing session state for hardened ${route.slug}`).toBeDefined();

        const actionableListeners = (latestTab?.listeners ?? []).filter((l) => !l.noise.isNoise);
        for (const l of actionableListeners) {
          hardenedFindingCount += l.findings.length;
        }
        for (const o of latestTab?.outgoing ?? []) {
          hardenedFindingCount += o.findings.length;
        }
        const topFrame = latestTab?.frames[0];
        if (
          topFrame?.reachability?.frameable === 'no' &&
          topFrame?.reachability?.popupReachable === 'isolated'
        ) {
          hardenedReachabilityVerified = true;
        }
      }

      expect(hardenedFindingCount).toBe(0);
      expect(hardenedReachabilityVerified).toBe(true);
      expect(pageErrors).toHaveLength(0);
    } finally {
      await context.close();
    }
  });

  it('collapses 3 noisy vendor listeners and shows badge count "1" for the real non-noise finding', async () => {
    const noiseUserData = await mkdtemp(path.join(tmpdir(), 'postprobe-pw-noise-'));
    const executablePath = resolveChromiumExecutable();
    const context = await chromium.launchPersistentContext(noiseUserData, {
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
      if (!sw) {
        sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
      }

      const page = await context.newPage();
      const pageErrors: string[] = [];
      const consoleErrors: string[] = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));
      page.on('console', (msg) => {
        if (msg.type() === 'error') consoleErrors.push(msg.text());
      });

      await page.goto(`${vulnServer.url}/case-noise-spa`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(450);

      const snapshot = await sw.evaluate(async () => {
        const data = await chrome.storage.session.get('postprobe_tabs');
        const allTabs = (data.postprobe_tabs as Record<string, TabSessionState>) ?? {};
        const latestTab = Object.values(allTabs).sort((a, b) => b.updatedAt - a.updatedAt)[0];
        if (!latestTab) return null;
        const badgeText = await chrome.action.getBadgeText({ tabId: latestTab.tabId });
        return {
          badgeText,
          totalListeners: latestTab.listeners.length,
          noiseVendors: latestTab.listeners.filter((l) => l.noise.isNoise).map((l) => l.noise.vendor),
          actionableFindings: latestTab.listeners
            .filter((l) => !l.noise.isNoise)
            .flatMap((l) => l.findings.map((f) => f.ruleId)),
        };
      });

      expect(snapshot).not.toBeNull();
      expect(snapshot?.totalListeners).toBe(4);
      expect(snapshot?.noiseVendors).toHaveLength(3);
      expect(snapshot?.actionableFindings).toEqual(['PP-001']);
      expect(snapshot?.badgeText).toBe('1');
      expect(pageErrors).toHaveLength(0);
      expect(consoleErrors).toHaveLength(0);
    } finally {
      await context.close();
      await rm(noiseUserData, { recursive: true, force: true });
    }
  });
});
