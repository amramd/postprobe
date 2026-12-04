import type { DefineAPI, SDK } from 'caido:plugin';
import {
  analyzeOutgoing,
  toMarkdownReport,
} from '@postprobe/core';
import type {
  IngestBatchPayload,
  IngestConfig,
  PluginStats,
} from './api-types.js';
import {
  clearProjectRecords,
  getListenerRecord,
  initDatabase,
  listListenerRecords,
  markListenerPromoted,
  upsertListenerRecord,
  upsertOutgoingRecord,
  type StoredListenerRecord,
} from './db.js';
import {
  analyzeWithCaidoEnrichment,
  findAnchorRequestForUrl,
  normalizeUrlForMatch,
} from './enrichment.js';

export type {
  IngestBatchPayload,
  IngestConfig,
  IngestListenerItem,
  IngestOutgoingItem,
  PluginStats,
  PostProbeBackendAPI,
  StoredListenerRecord,
} from './api-types.js';

const DEFAULT_INGEST_CONFIG: IngestConfig = {
  sentinelHost: 'postprobe.caido.local',
  sentinelPath: '/ingest',
  ingestToken: '',
};

const KV_CONFIG_KEY = 'postprobe_ingest_config';
const passivelyCachedBundles = new Map<string, string>();
let runtimeIngestConfig: IngestConfig = { ...DEFAULT_INGEST_CONFIG };

async function getActiveProjectId(sdk: SDK): Promise<string> {
  try {
    const proj = await sdk.projects.getCurrent();
    return proj ? String(proj.getId()) : 'default';
  } catch {
    return 'default';
  }
}

async function loadIngestConfig(sdk: SDK): Promise<IngestConfig> {
  try {
    const stored = await sdk.kv?.get<Record<string, string>>(KV_CONFIG_KEY);
    if (stored) {
      runtimeIngestConfig = {
        sentinelHost: stored.sentinelHost || DEFAULT_INGEST_CONFIG.sentinelHost,
        sentinelPath: stored.sentinelPath || DEFAULT_INGEST_CONFIG.sentinelPath,
        ingestToken: stored.ingestToken ?? '',
      };
    }
  } catch {
    // Fallback to in-memory config
  }
  return runtimeIngestConfig;
}

async function getIngestConfigHandler(sdk: SDK): Promise<IngestConfig> {
  return loadIngestConfig(sdk);
}

async function setIngestConfigHandler(
  sdk: SDK,
  partial: Partial<IngestConfig>
): Promise<IngestConfig> {
  const current = await loadIngestConfig(sdk);
  const next: IngestConfig = {
    sentinelHost: (partial.sentinelHost ?? current.sentinelHost).trim() || DEFAULT_INGEST_CONFIG.sentinelHost,
    sentinelPath: (partial.sentinelPath ?? current.sentinelPath).trim() || DEFAULT_INGEST_CONFIG.sentinelPath,
    ingestToken: partial.ingestToken ?? current.ingestToken,
  };
  runtimeIngestConfig = next;
  try {
    await sdk.kv?.set(KV_CONFIG_KEY, { ...next });
  } catch {
    // Keep runtimeIngestConfig even if kv is unavailable in test mocks
  }
  return next;
}

async function ingestBatchHandler(
  sdk: SDK,
  payload: IngestBatchPayload
): Promise<{ ingestedListeners: number; ingestedOutgoing: number }> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  const projectId = await getActiveProjectId(sdk);

  let ingestedListeners = 0;
  let ingestedOutgoing = 0;

  for (const item of payload.listeners ?? []) {
    if (!item?.listener) continue;
    const analysis = await analyzeWithCaidoEnrichment(
      sdk,
      item.listener,
      item.headers,
      passivelyCachedBundles
    );
    await upsertListenerRecord(db, projectId, item.listener, analysis, item.headers);
    ingestedListeners++;
  }

  for (const item of payload.outgoing ?? []) {
    if (!item?.outgoing) continue;
    const outRes = analyzeOutgoing(item.outgoing);
    await upsertOutgoingRecord(db, projectId, item.outgoing, outRes.findings);
    ingestedOutgoing++;
  }

  return { ingestedListeners, ingestedOutgoing };
}

async function listListenersHandler(sdk: SDK): Promise<StoredListenerRecord[]> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  const projectId = await getActiveProjectId(sdk);
  return listListenerRecords(db, projectId);
}

async function getListenerDetailHandler(
  sdk: SDK,
  listenerId: string
): Promise<StoredListenerRecord | null> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  return (await getListenerRecord(db, listenerId)) ?? null;
}

async function enrichListenerHandler(
  sdk: SDK,
  listenerId: string
): Promise<StoredListenerRecord | null> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  const existing = await getListenerRecord(db, listenerId);
  if (!existing || !existing.analysis.listener) return existing ?? null;

  const updated = await analyzeWithCaidoEnrichment(
    sdk,
    existing.analysis.listener,
    existing.headers ?? undefined,
    passivelyCachedBundles
  );
  await upsertListenerRecord(
    db,
    existing.projectId,
    existing.analysis.listener,
    updated,
    existing.headers ?? undefined
  );
  return (await getListenerRecord(db, listenerId)) ?? null;
}

async function promoteFindingHandler(
  sdk: SDK,
  listenerId: string
): Promise<{ promotedCount: number; skippedDuplicates: number }> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  const record = await getListenerRecord(db, listenerId);
  if (!record || record.analysis.findings.length === 0) {
    return { promotedCount: 0, skippedDuplicates: 0 };
  }

  const anchorUrl = record.scriptUrl ?? record.frameUrl;
  const request = await findAnchorRequestForUrl(sdk, anchorUrl);
  if (!request) {
    throw new Error(`No Caido request found matching ${anchorUrl} to attach finding.`);
  }

  let promotedCount = 0;
  let skippedDuplicates = 0;

  for (const f of record.analysis.findings) {
    const dedupeKey = `postprobe:${record.origin}:${f.ruleId}:${record.scriptUrl ?? record.frameUrl}`;
    const alreadyExists = await sdk.findings.exists(dedupeKey);
    if (alreadyExists) {
      skippedDuplicates++;
      continue;
    }

    await sdk.findings.create({
      title: `[PostProbe ${f.ruleId}] ${f.title}`,
      description: toMarkdownReport([f], `PostProbe ${f.ruleId} Finding`),
      reporter: 'PostProbe',
      dedupeKey,
      request,
    });
    promotedCount++;
  }

  await markListenerPromoted(db, listenerId);
  return { promotedCount, skippedDuplicates };
}

async function clearProjectHandler(sdk: SDK): Promise<{ ok: boolean }> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  const projectId = await getActiveProjectId(sdk);
  await clearProjectRecords(db, projectId);
  return { ok: true };
}

async function getStatsHandler(sdk: SDK): Promise<PluginStats> {
  const rows = await listListenersHandler(sdk);
  let helperResolvedCount = 0;
  let actionableFindings = 0;
  let noiseCount = 0;

  for (const row of rows) {
    if (row.helperResolved) helperResolvedCount++;
    if (row.isNoise) {
      noiseCount++;
    } else {
      actionableFindings += row.findingsCount;
    }
  }

  return {
    totalListeners: rows.length,
    helperResolvedCount,
    actionableFindings,
    noiseCount,
  };
}

export type API = DefineAPI<{
  ingestBatch: typeof ingestBatchHandler;
  listListeners: typeof listListenersHandler;
  getListenerDetail: typeof getListenerDetailHandler;
  enrichListener: typeof enrichListenerHandler;
  promoteFinding: typeof promoteFindingHandler;
  clearProject: typeof clearProjectHandler;
  getStats: typeof getStatsHandler;
  getIngestConfig: typeof getIngestConfigHandler;
  setIngestConfig: typeof setIngestConfigHandler;
}>;

export async function init(sdk: SDK<API>): Promise<void> {
  const db = await sdk.meta.db();
  await initDatabase(db);
  await loadIngestConfig(sdk);

  // Caido-native proxy sentinel ingest (DOMLogger++ pattern):
  // Intercepts POST http://postprobe.caido.local/ingest routed through Caido's proxy
  sdk.events.onInterceptRequest(async (cbSdk, request) => {
    try {
      const cfg = await loadIngestConfig(cbSdk);
      const method = request.getMethod().toUpperCase();
      const host = request.getHost().toLowerCase();
      const reqPath = request.getPath();

      if (
        method !== 'POST' ||
        host !== cfg.sentinelHost.toLowerCase() ||
        reqPath !== cfg.sentinelPath
      ) {
        return;
      }

      if (cfg.ingestToken) {
        const tokenHeader = request.getHeader('X-PostProbe-Token')?.[0] ?? '';
        if (tokenHeader !== cfg.ingestToken) {
          return;
        }
      }

      const rawBody = request.getBody()?.toText();
      if (!rawBody) return;
      const parsed = JSON.parse(rawBody) as IngestBatchPayload;
      await ingestBatchHandler(cbSdk, parsed);
    } catch {
      // Fail open so proxy traffic is never disrupted
    }
  });

  // Passively index intercepted JS & source-map responses for instant helper enrichment
  sdk.events.onInterceptResponse((_sdk, request, response) => {
    try {
      const url = request.getUrl();
      const cleanUrl = normalizeUrlForMatch(url);
      const lower = cleanUrl.toLowerCase();
      if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.map')) {
        const text = response.getBody()?.toText();
        if (text) {
          if (passivelyCachedBundles.size > 200) {
            const first = passivelyCachedBundles.keys().next().value;
            if (first) passivelyCachedBundles.delete(first);
          }
          passivelyCachedBundles.set(url, text);
          passivelyCachedBundles.set(cleanUrl, text);
        }
      }
    } catch {
      // Fail open on passive cache errors
    }
  });

  sdk.api.register('ingestBatch', ingestBatchHandler);
  sdk.api.register('listListeners', listListenersHandler);
  sdk.api.register('getListenerDetail', getListenerDetailHandler);
  sdk.api.register('enrichListener', enrichListenerHandler);
  sdk.api.register('promoteFinding', promoteFindingHandler);
  sdk.api.register('clearProject', clearProjectHandler);
  sdk.api.register('getStats', getStatsHandler);
  sdk.api.register('getIngestConfig', getIngestConfigHandler);
  sdk.api.register('setIngestConfig', setIngestConfigHandler);
}
