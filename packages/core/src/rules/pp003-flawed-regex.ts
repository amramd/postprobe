import type { CallExpression, Node as EstreeNode } from 'estree';
import type { CodeAnnotation, Finding, HeaderReachability, SinkFlow } from '../types.js';
import {
  extractCodeSnippet,
  getNodeColumn,
  getNodeLine,
  walkAst,
} from '../parser/js-parser.js';
import { inspectOriginRegex } from '../parser/regex-parser.js';
import {
  isOriginExpression,
  resolveRegexExpression,
  type HandlerScope,
} from '../analysis/scope-tracker.js';
import { generateFix } from '../remediate/fix-generator.js';
import { getMemberPropName, getStringLiteralValue } from './origin-ast-utils.js';

export interface Rule003Context {
  bodyNode: EstreeNode;
  scope: HandlerScope;
  sourceCode: string;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  filePath?: string;
  lineOffset?: number;
  helperResolved?: boolean;
}

export interface RegexCheckSummary {
  findings: Finding[];
  annotations: CodeAnnotation[];
  hasSafeRegexGuard: boolean;
}

/**
 * PP-003: Flawed Regular Expression Origin Guard (CWE-185).
 * Uses regexp-tree AST inspection for regex.test(origin), origin.match(regex), new RegExp(), and origin.search(str).
 */
export function runRule003(ctx: Rule003Context): RegexCheckSummary {
  const findings: Finding[] = [];
  const annotations: CodeAnnotation[] = [];
  const lineOffset = ctx.lineOffset ?? 0;
  let hasSafeRegexGuard = false;

  walkAst(ctx.bodyNode, (node) => {
    if (node.type !== 'CallExpression') return;
    const call = node as CallExpression;
    if (call.callee.type !== 'MemberExpression') return;

    const method = getMemberPropName(call.callee);
    if (!method) return;

    let pattern: string | undefined;
    let flags = '';
    let isImplicitSearchString = false;

    // Pattern A: regex.test(event.origin)
    if (
      method === 'test' &&
      call.arguments[0] &&
      call.arguments[0].type !== 'SpreadElement' &&
      isOriginExpression(call.arguments[0], ctx.scope)
    ) {
      const resolved = resolveRegexExpression(call.callee.object, ctx.scope);
      if (resolved) {
        pattern = resolved.pattern;
        flags = resolved.flags;
      }
    }

    // Pattern B: event.origin.match(regex)
    if (
      method === 'match' &&
      isOriginExpression(call.callee.object, ctx.scope) &&
      call.arguments[0] &&
      call.arguments[0].type !== 'SpreadElement'
    ) {
      const resolved = resolveRegexExpression(call.arguments[0], ctx.scope);
      if (resolved) {
        pattern = resolved.pattern;
        flags = resolved.flags;
      }
    }

    // Pattern C: event.origin.search(regex | "string")
    if (
      method === 'search' &&
      isOriginExpression(call.callee.object, ctx.scope) &&
      call.arguments[0] &&
      call.arguments[0].type !== 'SpreadElement'
    ) {
      const resolved = resolveRegexExpression(call.arguments[0], ctx.scope);
      if (resolved) {
        pattern = resolved.pattern;
        flags = resolved.flags;
      } else {
        const strArg = getStringLiteralValue(call.arguments[0]);
        if (strArg !== undefined) {
          pattern = strArg;
          flags = '';
          isImplicitSearchString = true;
        }
      }
    }

    if (pattern === undefined) return;

    const line = getNodeLine(call, lineOffset);
    const column = getNodeColumn(call);
    const inspection = inspectOriginRegex(pattern, flags);

    if (inspection.isSafe && !isImplicitSearchString) {
      hasSafeRegexGuard = true;
      annotations.push({
        line,
        column,
        kind: 'origin-safe',
        label: 'Strict anchored RegExp origin guard',
      });
      return;
    }

    const defects = [...inspection.defects];
    if (isImplicitSearchString && defects.length === 0) {
      defects.push({
        kind: 'implicit-search-regex',
        message:
          '`String.prototype.search(string)` implicitly compiles the string into an unanchored RegExp.',
        bypassExample: `https://untrusted.test/?${pattern}`,
      });
    }

    const primaryDefect = defects[0];
    if (!primaryDefect) return;

    annotations.push({
      line,
      column,
      kind: 'origin-unsafe',
      label: `Flawed RegExp origin guard (${primaryDefect.kind})`,
    });

    const hasCriticalSink = ctx.sinks.some(
      (s) => s.category === 'dom-xss' || s.category === 'state-action'
    );
    const severity =
      hasCriticalSink && ctx.reachability?.riskMultiplier === 'high' ? 'critical' : 'high';

    findings.push({
      ruleId: 'PP-003',
      title: 'Flawed regular expression origin guard',
      severity,
      confidence: 'high',
      cwe: 'CWE-185',
      summary: defects.map((d) => d.message).join(' '),
      evidence: {
        codeSnippet: extractCodeSnippet(ctx.sourceCode, call),
        line,
        column,
        bypassExample: primaryDefect.bypassExample,
        ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
      },
      sinks: ctx.sinks,
      ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
      remediation: generateFix({ ruleId: 'PP-003' }),
      ...(ctx.helperResolved ? { helperResolved: true } : {}),
    });
  });

  return { findings, annotations, hasSafeRegexGuard };
}
