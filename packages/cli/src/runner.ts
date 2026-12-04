import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import fg from 'fast-glob';
import {
  generateTestStub,
  toMarkdownReport,
  toSarif,
  type Finding,
  type Severity,
} from '@postprobe/core';
import { scanFileSource } from './ts-adapter.js';

export type OutputFormat = 'table' | 'json' | 'sarif' | 'markdown';

export interface ScanOptions {
  targetPath: string;
  format?: OutputFormat;
  outputFile?: string;
  failOn?: Severity;
  ignore?: string[];
  emitTestsDir?: string;
}

export interface ScanSummary {
  filesScanned: number;
  listenersAnalyzed: number;
  findings: Finding[];
  formattedOutput: string;
  shouldFail: boolean;
  emittedTestFiles: string[];
}

const DEFAULT_IGNORES = [
  '**/node_modules/**',
  '**/dist/**',
  '**/.next/**',
  '**/build/**',
  '**/coverage/**',
  '**/.output/**',
  '**/.wxt/**',
];

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function formatTableOutput(findings: Finding[], filesScanned: number, listenersAnalyzed: number): string {
  const lines: string[] = [
    `PostProbe Scan Complete — ${filesScanned} file(s) scanned, ${listenersAnalyzed} listener(s) analyzed, ${findings.length} finding(s) found.`,
    '',
  ];

  if (findings.length === 0) {
    lines.push('No actionable postMessage security issues detected.');
    return lines.join('\n');
  }

  lines.push(
    'SEVERITY  RULE    LOCATION                                  SUMMARY',
    '--------  ------  ----------------------------------------  --------------------------------------------------'
  );

  for (const f of findings) {
    const sev = f.severity.toUpperCase().padEnd(8);
    const rule = f.ruleId.padEnd(6);
    const locRaw = `${f.evidence.filePath ?? 'unknown'}:${f.evidence.line ?? 1}`;
    const loc = (locRaw.length > 40 ? `...${locRaw.slice(-37)}` : locRaw).padEnd(40);
    lines.push(`${sev}  ${rule}  ${loc}  ${f.title}`);
  }

  return lines.join('\n');
}

async function discoverFiles(targetPath: string, extraIgnores: string[]): Promise<string[]> {
  const resolved = path.resolve(targetPath);
  const info = await stat(resolved);

  if (info.isFile()) {
    return [resolved];
  }

  return fg(['**/*.{js,jsx,ts,tsx,mjs,cjs}'], {
    cwd: resolved,
    absolute: true,
    onlyFiles: true,
    ignore: [...DEFAULT_IGNORES, ...extraIgnores],
  });
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let cursor = 0;

  async function next(): Promise<void> {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx]!);
    }
  }

  const runners = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(runners);
  return results;
}

export async function runScan(options: ScanOptions): Promise<ScanSummary> {
  const format = options.format ?? 'table';
  const baseDir = path.resolve(options.targetPath);
  const files = await discoverFiles(options.targetPath, options.ignore ?? []);

  let listenersAnalyzed = 0;
  const allFindings: Finding[] = [];

  const fileResults = await mapWithConcurrency(files, 8, async (filePath) => {
    const content = await readFile(filePath, 'utf8');
    // Quick prefilter: only parse AST if file mentions message/postMessage/onmessage to keep large monorepos fast
    if (
      !content.includes('postMessage') &&
      !content.includes('onmessage') &&
      !content.includes('message')
    ) {
      return { listenersAnalyzed: 0, findings: [] as Finding[] };
    }
    const relPath = path.relative(baseDir, filePath) || path.basename(filePath);
    try {
      const res = scanFileSource(content, relPath);
      return {
        listenersAnalyzed: res.listenersAnalyzed,
        findings: res.findings,
      };
    } catch {
      return { listenersAnalyzed: 0, findings: [] as Finding[] };
    }
  });

  for (const r of fileResults) {
    listenersAnalyzed += r.listenersAnalyzed;
    allFindings.push(...r.findings);
  }

  let formattedOutput: string;
  switch (format) {
    case 'json':
      formattedOutput = JSON.stringify(
        {
          filesScanned: files.length,
          listenersAnalyzed,
          findings: allFindings,
        },
        null,
        2
      );
      break;
    case 'sarif':
      formattedOutput = JSON.stringify(toSarif(allFindings), null, 2);
      break;
    case 'markdown':
      formattedOutput = toMarkdownReport(allFindings);
      break;
    case 'table':
    default:
      formattedOutput = formatTableOutput(allFindings, files.length, listenersAnalyzed);
      break;
  }

  if (options.outputFile) {
    const outPath = path.resolve(options.outputFile);
    await mkdir(path.dirname(outPath), { recursive: true });
    await writeFile(outPath, `${formattedOutput}\n`, 'utf8');
  }

  const emittedTestFiles: string[] = [];
  if (options.emitTestsDir && allFindings.length > 0) {
    const testDir = path.resolve(options.emitTestsDir);
    await mkdir(testDir, { recursive: true });
    for (let i = 0; i < allFindings.length; i++) {
      const f = allFindings[i]!;
      const stubName = `${f.ruleId.toLowerCase()}-${i + 1}.regression.test.ts`;
      const stubPath = path.join(testDir, stubName);
      await writeFile(stubPath, generateTestStub(f), 'utf8');
      emittedTestFiles.push(stubPath);
    }
  }

  let shouldFail = false;
  if (options.failOn) {
    const threshold = SEVERITY_RANK[options.failOn];
    shouldFail = allFindings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
  }

  return {
    filesScanned: files.length,
    listenersAnalyzed,
    findings: allFindings,
    formattedOutput,
    shouldFail,
    emittedTestFiles,
  };
}
