#!/usr/bin/env node
import { Command } from 'commander';
import type { Severity } from '@postprobe/core';
import { runScan, type OutputFormat } from './runner.js';

export { scanFileSource, parseSourceWithBabel, normalizeBabelAstToEstree } from './ts-adapter.js';
export { runScan, type ScanOptions, type ScanSummary, type OutputFormat } from './runner.js';

const VALID_FORMATS = new Set<OutputFormat>(['table', 'json', 'sarif', 'markdown']);
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

export function createCliProgram(): Command {
  const program = new Command();

  program
    .name('postprobe')
    .description('Deterministic AST-driven security auditor for cross-window postMessage code')
    .version('1.0.0');

  program
    .command('scan')
    .description('Scan a file or repository for postMessage origin and dataflow vulnerabilities')
    .argument('<target-path>', 'Directory or file path to scan')
    .option('-f, --format <format>', 'Output format: table | json | sarif | markdown', 'table')
    .option('-o, --output <file>', 'Write report output to file')
    .option('--fail-on <severity>', 'Exit with code 1 when findings meet severity: critical | high | medium | low')
    .option('--ignore <globs...>', 'Additional glob patterns to ignore')
    .option('--emit-tests <dir>', 'Directory to emit Vitest regression test stubs')
    .action(
      async (
        targetPath: string,
        opts: {
          format: string;
          output?: string;
          failOn?: string;
          ignore?: string[];
          emitTests?: string;
        }
      ) => {
        const format = opts.format as OutputFormat;
        if (!VALID_FORMATS.has(format)) {
          console.error(`Invalid --format "${opts.format}". Expected table, json, sarif, or markdown.`);
          process.exitCode = 2;
          return;
        }

        let failOn: Severity | undefined;
        if (opts.failOn) {
          if (!VALID_SEVERITIES.has(opts.failOn as Severity)) {
            console.error(`Invalid --fail-on "${opts.failOn}". Expected critical, high, medium, or low.`);
            process.exitCode = 2;
            return;
          }
          failOn = opts.failOn as Severity;
        }

        const summary = await runScan({
          targetPath,
          format,
          outputFile: opts.output,
          failOn,
          ignore: opts.ignore,
          emitTestsDir: opts.emitTests,
        });

        console.log(summary.formattedOutput);
        if (summary.shouldFail) {
          process.exitCode = 1;
        }
      }
    );

  return program;
}

const isMainEntry =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('index.js') || process.argv[1].endsWith('postprobe'));

if (isMainEntry) {
  createCliProgram().parseAsync(process.argv).catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  });
}
