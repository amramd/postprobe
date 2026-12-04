import { defineBackground } from 'wxt/utils/define-background';
import {
  analyzeHeaders,
  analyzeListener,
  analyzeOutgoing,
  type CapturedListener,
  type CapturedOutgoingMessage,
  type RawHttpHeaders,
  type Severity,
} from '@postprobe/core';
import type {
  CaidoBridgeConfig,
  ContentToBackgroundMessage,
  TabSessionState,
  UiToBackgroundMessage,
} from '../src/shared/types';

const SESSION_KEY = 'postprobe_tabs';
const CAIDO_CONFIG_KEY = 'postprobe_caido_config';

const DEFAULT_CAIDO_CONFIG: CaidoBridgeConfig = {
  enabled: false,
  endpointUrl: 'http://postprobe.caido.local/ingest',
  ingestToken: '',
  domainAllowlist: [],
};

const scriptCache = new Map<string, string>();
const tabLocks = new Map<number, Promise<void>>();

function enqueueTabTask(tabId: number, fn: () => Promise<void>): Promise<void> {
  const prev = tabLocks.get(tabId) ?? Promise.resolve();
  const next = prev.then(fn, fn);
  tabLocks.set(tabId, next);
  return next;
}

function getSessionStorage(): chrome.storage.StorageArea {
  return chrome.storage.session ?? chrome.storage.local;
}

async function readAllTabs(): Promise<Record<string, TabSessionState>> {
  const data = await getSessionStorage().get(SESSION_KEY);
  return (data[SESSION_KEY] as Record<string, TabSessionState> | undefined) ?? {};
}

async function writeTabState(tabId: number, state: TabSessionState): Promise<void> {
  const all = await readAllTabs();
  all[String(tabId)] = state;
  await getSessionStorage().set({ [SESSION_KEY]: all });
}

function emptyTabState(tabId: number): TabSessionState {
  return {
    tabId,
    frames: {},
    listeners: [],
    outgoing: [],
    updatedAt: Date.now(),
  };
}

async function getTabState(tabId: number): Promise<TabSessionState> {
  const all = await readAllTabs();
  return all[String(tabId)] ?? emptyTabState(tabId);
}

async function fetchBundleSource(scriptUrl?: string): Promise<string | undefined> {
  if (!scriptUrl) return undefined;
  if (!scriptUrl.startsWith('http://') && !scriptUrl.startsWith('https://')) {
    return undefined;
  }
  const cached = scriptCache.get(scriptUrl);
  if (cached !== undefined) return cached;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const resp = await fetch(scriptUrl, { signal: controller.signal });
    clearTimeout(timer);
    if (!resp.ok) return undefined;
    const text = await resp.text();
    if (scriptCache.size > 100) {
      const firstKey = scriptCache.keys().next().value;
      if (firstKey) scriptCache.delete(firstKey);
    }
    scriptCache.set(scriptUrl, text);
    return text;
  } catch {
    return undefined;
  }
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#d97706',
  low: '#2563eb',
  info: '#52525b',
};

async function updateTabBadge(tabId: number, state: TabSessionState): Promise<void> {
  if (tabId < 0) return;
  let count = 0;
  let maxSev: Severity = 'info';

  for (const l of state.listeners) {
    if (l.noise.isNoise) continue;
    for (const f of l.findings) {
      count++;
      if (SEVERITY_WEIGHT[f.severity] > SEVERITY_WEIGHT[maxSev]) {
        maxSev = f.severity;
      }
    }
  }
  for (const o of state.outgoing) {
    for (const f of o.findings) {
      count++;
      if (SEVERITY_WEIGHT[f.severity] > SEVERITY_WEIGHT[maxSev]) {
        maxSev = f.severity;
      }
    }
  }

  try {
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : '' });
    if (count > 0) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: SEVERITY_COLORS[maxSev] });
    }
  } catch {
    // Tab might be closed
  }
}

async function getCaidoConfig(): Promise<CaidoBridgeConfig> {
  const data = await chrome.storage.local.get(CAIDO_CONFIG_KEY);
  return {
    ...DEFAULT_CAIDO_CONFIG,
    ...((data[CAIDO_CONFIG_KEY] as Partial<CaidoBridgeConfig> | undefined) ?? {}),
  };
}

function domainMatchesAllowlist(origin: string, allowlist: string[]): boolean {
  if (allowlist.length === 0) return true;
  try {
    const host = new URL(origin).hostname;
    return allowlist.some((d) => host === d || host.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

async function syncStateToCaido(state: TabSessionState, force = false): Promise<{ ok: boolean; error?: string }> {
  const cfg = await getCaidoConfig();
  if (!force && !cfg.enabled) return { ok: false, error: 'Caido bridge disabled' };
  if (!cfg.endpointUrl) return { ok: false, error: 'No endpoint URL configured' };

  const listeners = state.listeners
    .filter((l) => l.listener && domainMatchesAllowlist(l.listener.origin, cfg.domainAllowlist))
    .map((l) => ({
      listener: l.listener,
      headers: state.frames[l.listener!.frameId]?.headers,
      findings: l.findings,
    }));

  const outgoing = state.outgoing
    .filter((o) => o.message && domainMatchesAllowlist(o.message.sourceOrigin, cfg.domainAllowlist))
    .map((o) => ({
      outgoing: o.message,
      findings: o.findings,
    }));

  if (listeners.length === 0 && outgoing.length === 0) {
    return { ok: true };
  }

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (cfg.ingestToken) {
      headers['X-PostProbe-Token'] = cfg.ingestToken;
    }
    const resp = await fetch(cfg.endpointUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({ listeners, outgoing }),
    });
    return resp.ok ? { ok: true } : { ok: false, error: `HTTP ${resp.status}` };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Network error' };
  }
}

function extractHeadersFromResponse(
  responseHeaders?: chrome.webRequest.HttpHeader[]
): RawHttpHeaders {
  const out: RawHttpHeaders = {};
  if (!responseHeaders) return out;

  for (const h of responseHeaders) {
    const name = h.name.toLowerCase();
    const val = h.value ?? '';
    if (name === 'x-frame-options') out.xFrameOptions = val;
    if (name === 'content-security-policy') out.contentSecurityPolicy = val;
    if (name === 'cross-origin-opener-policy') out.crossOriginOpenerPolicy = val;
  }
  return out;
}

export default defineBackground(() => {
  const handleHeadersReceived = (
    details: chrome.webRequest.OnHeadersReceivedDetails
  ): chrome.webRequest.BlockingResponse | undefined => {
    if (details.tabId < 0) return undefined;
    if (details.type !== 'main_frame' && details.type !== 'sub_frame') return undefined;

    const rawHeaders = extractHeadersFromResponse(details.responseHeaders);
    const reachability = analyzeHeaders(rawHeaders);
    let origin = 'null';
    try {
      origin = new URL(details.url).origin;
    } catch {
      origin = 'null';
    }

    void enqueueTabTask(details.tabId, async () => {
      const state =
        details.type === 'main_frame'
          ? emptyTabState(details.tabId)
          : await getTabState(details.tabId);

      state.frames[details.frameId] = {
        frameId: details.frameId,
        parentFrameId: details.parentFrameId >= 0 ? details.parentFrameId : undefined,
        frameUrl: details.url,
        origin,
        headers: rawHeaders,
        reachability,
      };

      // Recompute reachability on existing listeners in this frame if they arrived first
      for (let i = 0; i < state.listeners.length; i++) {
        const entry = state.listeners[i]!;
        if (entry.listener?.frameId === details.frameId) {
          const bundleSource = await fetchBundleSource(entry.listener.scriptUrl);
          state.listeners[i] = analyzeListener(entry.listener, {
            headers: rawHeaders,
            frameOrigin: origin,
            bundleSource,
          });
        }
      }

      state.updatedAt = Date.now();
      await writeTabState(details.tabId, state);
      await updateTabBadge(details.tabId, state);
    });
    return undefined;
  };

  try {
    chrome.webRequest.onHeadersReceived.addListener(
      handleHeadersReceived,
      { urls: ['<all_urls>'], types: ['main_frame', 'sub_frame'] },
      ['responseHeaders', 'extraHeaders']
    );
  } catch {
    chrome.webRequest.onHeadersReceived.addListener(
      handleHeadersReceived,
      { urls: ['<all_urls>'], types: ['main_frame', 'sub_frame'] },
      ['responseHeaders']
    );
  }

  chrome.tabs.onRemoved.addListener((tabId) => {
    void enqueueTabTask(tabId, async () => {
      const all = await readAllTabs();
      delete all[String(tabId)];
      await getSessionStorage().set({ [SESSION_KEY]: all });
    });
  });

  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
    const msg = message as ContentToBackgroundMessage | UiToBackgroundMessage;
    if (!msg || typeof msg !== 'object' || !('type' in msg)) return false;

    if (msg.type === 'POSTPROBE_CAPTURED_LISTENER') {
      const tabId = sender.tab?.id ?? -1;
      const frameId = sender.frameId ?? 0;
      if (tabId < 0) return false;

      const fullListener: CapturedListener = {
        ...msg.listener,
        frameId,
      };

      void enqueueTabTask(tabId, async () => {
        const state = await getTabState(tabId);
        if (!state.frames[frameId]) {
          state.frames[frameId] = {
            frameId,
            frameUrl: fullListener.frameUrl,
            origin: fullListener.origin,
          };
        }
        const frameHeaders = state.frames[frameId]?.headers;
        const bundleSource = await fetchBundleSource(fullListener.scriptUrl);
        const analysis = analyzeListener(fullListener, {
          headers: frameHeaders,
          frameOrigin: fullListener.origin,
          bundleSource,
        });

        const dedupKey = `${frameId}:${fullListener.registrationType}:${fullListener.sourceCode}`;
        const existingIdx = state.listeners.findIndex(
          (item) =>
            `${item.listener?.frameId}:${item.listener?.registrationType}:${item.listener?.sourceCode}` ===
            dedupKey
        );
        if (existingIdx >= 0) {
          state.listeners[existingIdx] = analysis;
        } else {
          state.listeners.push(analysis);
        }

        state.updatedAt = Date.now();
        await writeTabState(tabId, state);
        await updateTabBadge(tabId, state);
        void syncStateToCaido(state, false);
      });
      return false;
    }

    if (msg.type === 'POSTPROBE_CAPTURED_OUTGOING') {
      const tabId = sender.tab?.id ?? -1;
      const frameId = sender.frameId ?? 0;
      if (tabId < 0) return false;

      const fullOutgoing: CapturedOutgoingMessage = {
        ...msg.outgoing,
        frameId,
      };

      void enqueueTabTask(tabId, async () => {
        const state = await getTabState(tabId);
        const frameHeaders = state.frames[frameId]?.headers;
        const analysis = analyzeOutgoing(fullOutgoing, frameHeaders);

        const dedupKey = `${frameId}:${fullOutgoing.targetOrigin}:${fullOutgoing.payloadKeys.join(',')}`;
        const exists = state.outgoing.some(
          (item) =>
            `${item.message?.frameId}:${item.message?.targetOrigin}:${item.message?.payloadKeys.join(',')}` ===
            dedupKey
        );
        if (!exists) {
          state.outgoing.push(analysis);
          state.updatedAt = Date.now();
          await writeTabState(tabId, state);
          await updateTabBadge(tabId, state);
          void syncStateToCaido(state, false);
        }
      });
      return false;
    }

    if (msg.type === 'POSTPROBE_GET_STATE') {
      void getTabState(msg.tabId).then((state) => sendResponse(state));
      return true;
    }

    if (msg.type === 'POSTPROBE_CLEAR_TAB') {
      void enqueueTabTask(msg.tabId, async () => {
        const clean = emptyTabState(msg.tabId);
        await writeTabState(msg.tabId, clean);
        await updateTabBadge(msg.tabId, clean);
        sendResponse(clean);
      });
      return true;
    }

    if (msg.type === 'POSTPROBE_GET_CAIDO_CONFIG') {
      void getCaidoConfig().then((cfg) => sendResponse(cfg));
      return true;
    }

    if (msg.type === 'POSTPROBE_SET_CAIDO_CONFIG') {
      void chrome.storage.local
        .set({ [CAIDO_CONFIG_KEY]: msg.config })
        .then(() => sendResponse({ ok: true }));
      return true;
    }

    if (msg.type === 'POSTPROBE_SYNC_CAIDO') {
      void getTabState(msg.tabId)
        .then((state) => syncStateToCaido(state, true))
        .then((res) => sendResponse(res));
      return true;
    }

    return false;
  });
});
