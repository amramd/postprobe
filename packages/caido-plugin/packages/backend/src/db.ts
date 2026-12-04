import type { Database } from 'sqlite';
import type {
  CapturedListener,
  CapturedOutgoingMessage,
  Finding,
  ListenerAnalysisResult,
  RawHttpHeaders,
} from '@postprobe/core';
import type { StoredListenerRecord, StoredOutgoingRecord } from './api-types.js';

export type { StoredListenerRecord, StoredOutgoingRecord };

export async function initDatabase(db: Database): Promise<void> {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS listeners (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      frame_url TEXT NOT NULL,
      origin TEXT NOT NULL,
      script_url TEXT,
      registration_type TEXT NOT NULL,
      is_bound_recovered INTEGER NOT NULL DEFAULT 0,
      unwrapped_from TEXT,
      helper_resolved INTEGER NOT NULL DEFAULT 0,
      is_noise INTEGER NOT NULL DEFAULT 0,
      noise_vendor TEXT,
      source_code TEXT NOT NULL,
      headers_json TEXT,
      analysis_json TEXT NOT NULL,
      findings_count INTEGER NOT NULL DEFAULT 0,
      max_severity TEXT NOT NULL DEFAULT 'info',
      promoted INTEGER NOT NULL DEFAULT 0,
      captured_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      listener_id TEXT NOT NULL,
      project_id TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      cwe TEXT NOT NULL,
      finding_json TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS outgoing_messages (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      frame_url TEXT NOT NULL,
      source_origin TEXT NOT NULL,
      target_origin TEXT NOT NULL,
      outgoing_json TEXT NOT NULL,
      findings_json TEXT NOT NULL,
      captured_at INTEGER NOT NULL
    );
  `);
}

const SEV_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function computeMaxSeverity(findings: Finding[]): string {
  let best = 'info';
  for (const f of findings) {
    if ((SEV_ORDER[f.severity] ?? 0) > (SEV_ORDER[best] ?? 0)) {
      best = f.severity;
    }
  }
  return best;
}

export async function upsertListenerRecord(
  db: Database,
  projectId: string,
  listener: CapturedListener,
  analysis: ListenerAnalysisResult,
  headers?: RawHttpHeaders
): Promise<void> {
  const maxSeverity = computeMaxSeverity(analysis.findings);
  const upsertListenerStmt = await db.prepare(`
    INSERT INTO listeners (
      id, project_id, frame_url, origin, script_url, registration_type,
      is_bound_recovered, unwrapped_from, helper_resolved, is_noise, noise_vendor,
      source_code, headers_json, analysis_json, findings_count, max_severity, promoted, captured_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    ON CONFLICT(id) DO UPDATE SET
      helper_resolved = excluded.helper_resolved,
      analysis_json = excluded.analysis_json,
      findings_count = excluded.findings_count,
      max_severity = excluded.max_severity,
      headers_json = COALESCE(excluded.headers_json, listeners.headers_json)
  `);

  await upsertListenerStmt.run(
    listener.id,
    projectId,
    listener.frameUrl,
    listener.origin,
    listener.scriptUrl ?? null,
    listener.registrationType,
    listener.isBoundRecovered ? 1 : 0,
    listener.unwrappedFrom ?? null,
    analysis.helperResolved ? 1 : 0,
    analysis.noise.isNoise ? 1 : 0,
    analysis.noise.vendor ?? null,
    listener.sourceCode,
    headers ? JSON.stringify(headers) : null,
    JSON.stringify(analysis),
    analysis.findings.length,
    maxSeverity,
    listener.capturedAt
  );

  const deleteFindingsStmt = await db.prepare('DELETE FROM findings WHERE listener_id = ?');
  await deleteFindingsStmt.run(listener.id);

  const insertFindingStmt = await db.prepare(`
    INSERT INTO findings (id, listener_id, project_id, rule_id, severity, title, cwe, finding_json, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (let i = 0; i < analysis.findings.length; i++) {
    const f = analysis.findings[i]!;
    await insertFindingStmt.run(
      `${listener.id}:${f.ruleId}:${i}`,
      listener.id,
      projectId,
      f.ruleId,
      f.severity,
      f.title,
      f.cwe,
      JSON.stringify(f),
      Date.now()
    );
  }
}

export async function upsertOutgoingRecord(
  db: Database,
  projectId: string,
  outgoing: CapturedOutgoingMessage,
  findings: Finding[]
): Promise<void> {
  const stmt = await db.prepare(`
    INSERT INTO outgoing_messages (
      id, project_id, frame_url, source_origin, target_origin, outgoing_json, findings_json, captured_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      findings_json = excluded.findings_json
  `);
  await stmt.run(
    outgoing.id,
    projectId,
    outgoing.frameUrl,
    outgoing.sourceOrigin,
    outgoing.targetOrigin,
    JSON.stringify(outgoing),
    JSON.stringify(findings),
    outgoing.capturedAt
  );
}

interface RawListenerRow {
  id: string;
  project_id: string;
  frame_url: string;
  origin: string;
  script_url: string | null;
  registration_type: string;
  is_bound_recovered: number;
  unwrapped_from: string | null;
  helper_resolved: number;
  is_noise: number;
  noise_vendor: string | null;
  source_code: string;
  headers_json: string | null;
  analysis_json: string;
  findings_count: number;
  max_severity: string;
  promoted: number;
  captured_at: number;
}

function mapListenerRow(row: RawListenerRow): StoredListenerRecord {
  return {
    id: row.id,
    projectId: row.project_id,
    frameUrl: row.frame_url,
    origin: row.origin,
    scriptUrl: row.script_url,
    registrationType: row.registration_type,
    isBoundRecovered: row.is_bound_recovered === 1,
    unwrappedFrom: row.unwrapped_from,
    helperResolved: row.helper_resolved === 1,
    isNoise: row.is_noise === 1,
    noiseVendor: row.noise_vendor,
    sourceCode: row.source_code,
    headers: row.headers_json ? (JSON.parse(row.headers_json) as RawHttpHeaders) : null,
    analysis: JSON.parse(row.analysis_json) as ListenerAnalysisResult,
    findingsCount: row.findings_count,
    maxSeverity: row.max_severity,
    promoted: row.promoted === 1,
    capturedAt: row.captured_at,
  };
}

export async function listListenerRecords(
  db: Database,
  projectId: string
): Promise<StoredListenerRecord[]> {
  const stmt = await db.prepare(
    'SELECT * FROM listeners WHERE project_id = ? ORDER BY captured_at DESC'
  );
  const rows = await stmt.all<RawListenerRow>(projectId);
  return rows.map(mapListenerRow);
}

export async function getListenerRecord(
  db: Database,
  id: string
): Promise<StoredListenerRecord | undefined> {
  const stmt = await db.prepare('SELECT * FROM listeners WHERE id = ?');
  const row = await stmt.get<RawListenerRow>(id);
  return row ? mapListenerRow(row) : undefined;
}

export async function markListenerPromoted(db: Database, id: string): Promise<void> {
  const stmt = await db.prepare('UPDATE listeners SET promoted = 1 WHERE id = ?');
  await stmt.run(id);
}

export async function clearProjectRecords(db: Database, projectId: string): Promise<void> {
  await (await db.prepare('DELETE FROM findings WHERE project_id = ?')).run(projectId);
  await (await db.prepare('DELETE FROM listeners WHERE project_id = ?')).run(projectId);
  await (await db.prepare('DELETE FROM outgoing_messages WHERE project_id = ?')).run(projectId);
}
