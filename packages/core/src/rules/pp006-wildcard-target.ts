import type { CallExpression, Expression, Node as EstreeNode } from 'estree';
import type {
  CapturedOutgoingMessage,
  Finding,
  HeaderReachability,
} from '../types.js';
import { extractCodeSnippet, getNodeColumn, getNodeLine, walkAst } from '../parser/js-parser.js';
import {
  detectSensitiveKeysFromList,
  inspectPayloadExpressionSensitivity,
  looksLikeJwtValue,
  matchSensitiveName,
} from '../analysis/sensitive.js';
import { generateFix } from '../remediate/fix-generator.js';
import { getMemberPropName, getStringLiteralValue } from './origin-ast-utils.js';
import type { HandlerScope } from '../analysis/scope-tracker.js';

export interface StaticRule006Context {
  astNode: EstreeNode;
  sourceCode: string;
  scope?: HandlerScope;
  reachability?: HeaderReachability;
  filePath?: string;
  lineOffset?: number;
}

function isSensitiveIdentifierInScope(
  expr: Expression,
  scope?: HandlerScope
): { isSensitive: boolean; matchedPatterns: string[]; keys: string[] } {
  const direct = inspectPayloadExpressionSensitivity(expr);
  if (direct.isSensitive) return direct;

  if (scope && expr.type === 'Identifier') {
    const resolved = scope.constants.get(expr.name);
    if (resolved) {
      return inspectPayloadExpressionSensitivity(resolved);
    }
  }
  return direct;
}

/**
 * PP-006 (Static AST): Wildcard `postMessage(payload, "*")` with sensitive payload (CWE-200).
 * Benign UI signaling like `{ type: "resize", height: 420 }` with "*" is NOT flagged.
 */
export function runStaticRule006(ctx: StaticRule006Context): Finding[] {
  const findings: Finding[] = [];
  const lineOffset = ctx.lineOffset ?? 0;

  walkAst(ctx.astNode, (node) => {
    if (node.type !== 'CallExpression') return;
    const call = node as CallExpression;
    if (call.callee.type !== 'MemberExpression') return;

    const method = getMemberPropName(call.callee);
    if (method !== 'postMessage') return;

    const payloadArg = call.arguments[0];
    const targetOriginArg = call.arguments[1];
    if (!payloadArg || payloadArg.type === 'SpreadElement') return;
    if (!targetOriginArg || targetOriginArg.type === 'SpreadElement') return;

    let targetStr = getStringLiteralValue(targetOriginArg);
    if (targetStr === undefined && ctx.scope && targetOriginArg.type === 'Identifier') {
      const resolved = ctx.scope.constants.get(targetOriginArg.name);
      if (resolved) targetStr = getStringLiteralValue(resolved);
    }
    if (targetStr !== '*') return;

    const sensitivity = isSensitiveIdentifierInScope(payloadArg, ctx.scope);
    if (!sensitivity.isSensitive) return;

    const line = getNodeLine(call, lineOffset);
    const column = getNodeColumn(call);

    findings.push({
      ruleId: 'PP-006',
      title: 'Wildcard targetOrigin "*" used with sensitive postMessage payload',
      severity: 'high',
      confidence: 'high',
      cwe: 'CWE-200',
      summary: `\`postMessage(..., "*")\` exposes sensitive fields (${sensitivity.matchedPatterns.join(', ')}) to any cross-origin parent, opener, or embedded frame.`,
      evidence: {
        codeSnippet: extractCodeSnippet(ctx.sourceCode, call),
        line,
        column,
        bypassExample: 'Any cross-origin opener/embedder receives the broadcast payload',
        ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
      },
      sinks: [
        {
          category: 'data-disclosure',
          sinkName: 'postMessage',
          expression: extractCodeSnippet(ctx.sourceCode, call),
          line,
          taintedFrom: sensitivity.matchedPatterns,
        },
      ],
      ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
      remediation: generateFix({ ruleId: 'PP-006' }),
    });
  });

  return findings;
}

/**
 * PP-006 (Runtime): Analyze a CapturedOutgoingMessage for wildcard "*" sensitive exposure.
 */
export function analyzeOutgoingMessage(
  msg: CapturedOutgoingMessage,
  reachability?: HeaderReachability
): Finding[] {
  if (msg.targetOrigin !== '*') return [];

  const keyHits = detectSensitiveKeysFromList(msg.payloadKeys);
  const combinedPatterns = Array.from(
    new Set([
      ...msg.matchedPatterns,
      ...keyHits,
      ...(msg.payloadKeys.some((k) => looksLikeJwtValue(k) || matchSensitiveName(k)) ? keyHits : []),
    ])
  );

  if (!msg.containsSensitivePattern && combinedPatterns.length === 0) {
    return [];
  }

  return [
    {
      ruleId: 'PP-006',
      title: 'Wildcard targetOrigin "*" used with sensitive postMessage payload',
      severity: 'high',
      confidence: 'high',
      cwe: 'CWE-200',
      summary: `Outgoing \`postMessage\` from \`${msg.sourceOrigin}\` used wildcard \`"*"\` while transmitting sensitive payload indicators (${combinedPatterns.join(', ') || 'sensitive pattern'}).`,
      evidence: {
        codeSnippet: `postMessage({ ${msg.payloadKeys.join(', ')} }, "*")`,
        bypassExample: 'Any cross-origin frame or window.open() opener receives this message',
      },
      sinks: [
        {
          category: 'data-disclosure',
          sinkName: 'postMessage',
          expression: `postMessage({ ${msg.payloadKeys.join(', ')} }, "*")`,
          line: 1,
          taintedFrom: combinedPatterns,
        },
      ],
      ...(reachability ? { reachability } : {}),
      remediation: generateFix({ ruleId: 'PP-006', allowedOriginHint: msg.sourceOrigin }),
    },
  ];
}
