import type { CallExpression, Node as EstreeNode } from 'estree';
import type { CodeAnnotation, Finding, HeaderReachability, SinkFlow } from '../types.js';
import {
  extractCodeSnippet,
  getNodeColumn,
  getNodeLine,
  walkAst,
} from '../parser/js-parser.js';
import { isSourceExpression, type HandlerScope } from '../analysis/scope-tracker.js';
import { generateFix } from '../remediate/fix-generator.js';
import { getMemberPropName, getStringLiteralValue } from './origin-ast-utils.js';

export interface Rule007Context {
  bodyNode: EstreeNode;
  scope: HandlerScope;
  sourceCode: string;
  sinks: SinkFlow[];
  hasValidOriginGuard: boolean;
  reachability?: HeaderReachability;
  filePath?: string;
  lineOffset?: number;
}

/**
 * PP-007: Unvalidated `event.source` Reply / Trust (CWE-345).
 */
export function runRule007(ctx: Rule007Context): {
  findings: Finding[];
  annotations: CodeAnnotation[];
} {
  const findings: Finding[] = [];
  const annotations: CodeAnnotation[] = [];
  const lineOffset = ctx.lineOffset ?? 0;

  walkAst(ctx.bodyNode, (node) => {
    if (node.type !== 'CallExpression') return;
    const call = node as CallExpression;
    if (call.callee.type !== 'MemberExpression') return;

    const method = getMemberPropName(call.callee);
    if (method !== 'postMessage') return;

    if (!isSourceExpression(call.callee.object, ctx.scope)) return;

    const targetOriginArg = call.arguments[1];
    const targetOrigin =
      targetOriginArg && targetOriginArg.type !== 'SpreadElement'
        ? getStringLiteralValue(targetOriginArg)
        : undefined;

    // If origin is strictly validated AND targetOrigin is not '*', replying to event.source is safe
    if (ctx.hasValidOriginGuard && targetOrigin !== '*') {
      return;
    }

    const line = getNodeLine(call, lineOffset);
    const column = getNodeColumn(call);

    annotations.push({
      line,
      column,
      kind: 'origin-unsafe',
      label: 'Unvalidated event.source.postMessage reply',
    });

    findings.push({
      ruleId: 'PP-007',
      title: 'Reply sent to unvalidated event.source',
      severity: targetOrigin === '*' || !ctx.hasValidOriginGuard ? 'high' : 'medium',
      confidence: 'high',
      cwe: 'CWE-345',
      summary:
        targetOrigin === '*'
          ? '`event.source.postMessage(..., "*")` replies to the sender window using wildcard `"*"` without binding the target origin.'
          : '`event.source.postMessage(...)` replies to an unverified `MessageEvent.source` without prior strict `event.origin` validation.',
      evidence: {
        codeSnippet: extractCodeSnippet(ctx.sourceCode, call),
        line,
        column,
        bypassExample: 'Untrusted opener/iframe posts a message and receives the reply payload',
        ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
      },
      sinks: ctx.sinks,
      ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
      remediation: generateFix({ ruleId: 'PP-007' }),
    });
  });

  return { findings, annotations };
}
