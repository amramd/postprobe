import type { Node as EstreeNode } from 'estree';
import type {
  Finding,
  HeaderReachability,
  Severity,
  SinkFlow,
} from '../types.js';
import { extractCodeSnippet, getNodeColumn, getNodeLine } from '../parser/js-parser.js';
import { generateFix } from '../remediate/fix-generator.js';

export interface Rule001Context {
  bodyNode: EstreeNode;
  sourceCode: string;
  readsEventData: boolean;
  hasNonTrivialAction: boolean;
  isBenignTelemetryOnly: boolean;
  hasOriginCheck: boolean;
  hasSourceCheck: boolean;
  hasResolvedStrictHelper: boolean;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  filePath?: string;
  lineOffset?: number;
}

function computeSeverity(sinks: SinkFlow[], reachability?: HeaderReachability): {
  severity: Severity;
  confidence: 'high' | 'medium';
} {
  const hasCriticalSink = sinks.some(
    (s) => s.category === 'dom-xss' || s.category === 'state-action'
  );
  const hasHighSink = sinks.some(
    (s) =>
      s.category === 'navigation' ||
      s.category === 'data-disclosure' ||
      s.category === 'storage'
  );

  const isLockedDown =
    reachability?.frameable === 'no' && reachability?.popupReachable === 'isolated';

  if (hasCriticalSink) {
    return {
      severity: isLockedDown ? 'high' : 'critical',
      confidence: 'high',
    };
  }
  if (hasHighSink) {
    return {
      severity: 'high',
      confidence: 'high',
    };
  }
  return {
    severity: 'medium',
    confidence: 'medium',
  };
}

/**
 * PP-001: Missing Origin Validation (CWE-345 / CWE-940).
 */
export function runRule001(ctx: Rule001Context): Finding[] {
  if (!ctx.readsEventData) return [];
  if (!ctx.hasNonTrivialAction || ctx.isBenignTelemetryOnly) return [];
  if (ctx.hasOriginCheck || ctx.hasSourceCheck || ctx.hasResolvedStrictHelper) return [];

  const { severity, confidence } = computeSeverity(ctx.sinks, ctx.reachability);
  const line = getNodeLine(ctx.bodyNode, ctx.lineOffset ?? 0);
  const column = getNodeColumn(ctx.bodyNode);
  const sinkSummary =
    ctx.sinks.length > 0
      ? `flows into ${ctx.sinks.map((s) => `\`${s.sinkName}\``).join(', ')}`
      : 'performs a state-changing or external operation';

  return [
    {
      ruleId: 'PP-001',
      title: 'Missing origin validation in postMessage listener',
      severity,
      confidence,
      cwe: 'CWE-345 / CWE-940',
      summary: `The listener consumes \`event.data\` and ${sinkSummary} with zero validation of \`event.origin\` or \`event.source\`.`,
      evidence: {
        codeSnippet: extractCodeSnippet(ctx.sourceCode, ctx.bodyNode),
        line,
        column,
        bypassExample: 'Any cross-origin frame or popup (https://untrusted.example) can send arbitrary payloads',
        ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
      },
      sinks: ctx.sinks,
      ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
      remediation: generateFix({ ruleId: 'PP-001' }),
    },
  ];
}
