import type {
  BinaryExpression,
  CallExpression,
  Expression,
  Node as EstreeNode,
  UnaryExpression,
} from 'estree';
import type { CodeAnnotation, Finding, HeaderReachability, SinkFlow } from '../types.js';
import {
  extractCodeSnippet,
  getNodeColumn,
  getNodeLine,
  walkAst,
} from '../parser/js-parser.js';
import { isOriginExpression, type HandlerScope } from '../analysis/scope-tracker.js';
import { generateFix } from '../remediate/fix-generator.js';
import { getMemberPropName, getStringLiteralValue } from './origin-ast-utils.js';

export interface Rule002Context {
  bodyNode: EstreeNode;
  scope: HandlerScope;
  sourceCode: string;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  filePath?: string;
  lineOffset?: number;
  helperResolved?: boolean;
}

const WEAK_ORIGIN_METHODS = new Set(['includes', 'startsWith', 'endsWith', 'indexOf']);

function buildWeakBypassExample(method: string, patternArg: string | undefined): string {
  const sample = patternArg ?? 'trusted.example';
  const withScheme = sample.startsWith('http://') || sample.startsWith('https://')
    ? sample
    : `https://${sample}`;

  switch (method) {
    case 'startsWith':
      return `${withScheme}.untrusted.test`;
    case 'endsWith': {
      const stripped = sample.replace(/^https?:\/\//, '');
      return `https://evil-${stripped}`;
    }
    case 'includes':
    case 'indexOf':
      return sample.startsWith('http')
        ? `${sample}.untrusted.test`
        : `https://untrusted.test/${sample}`;
    default:
      return `${withScheme}.untrusted.test`;
  }
}

function isMeaningfulIndexOfCheck(callNode: CallExpression, ancestors: EstreeNode[]): boolean {
  const parent = ancestors[ancestors.length - 1];
  if (!parent) return true;
  if (parent.type === 'UnaryExpression' && (parent as UnaryExpression).operator === '~') {
    return true;
  }
  if (parent.type === 'VariableDeclarator' || parent.type === 'AssignmentExpression') {
    return true;
  }
  if (parent.type !== 'BinaryExpression') return false;
  const bin = parent as BinaryExpression;
  const other = bin.left === callNode ? bin.right : bin.left;
  if (other.type === 'UnaryExpression' && (other as UnaryExpression).operator === '-') {
    const arg = (other as UnaryExpression).argument;
    if (arg.type === 'Literal' && arg.value === 1) {
      return (
        bin.operator === '!==' ||
        bin.operator === '!=' ||
        bin.operator === '===' ||
        bin.operator === '==' ||
        bin.operator === '>'
      );
    }
  }
  if (other.type === 'Literal' && other.value === 0) {
    return bin.operator === '>=' || bin.operator === '<' || bin.operator === '>' || bin.operator === '<=';
  }
  return true;
}

/**
 * PP-002: Detect weak substring, prefix, or suffix checks on event.origin.
 * Strictly distinguishes `event.origin.includes(...)` (UNSAFE) from `ALLOWLIST.includes(event.origin)` (SAFE).
 */
export function runRule002(ctx: Rule002Context): {
  findings: Finding[];
  annotations: CodeAnnotation[];
} {
  const findings: Finding[] = [];
  const annotations: CodeAnnotation[] = [];
  const lineOffset = ctx.lineOffset ?? 0;

  walkAst(ctx.bodyNode, (node, walkCtx) => {
    if (node.type !== 'CallExpression') return;
    const call = node as CallExpression;
    if (call.callee.type !== 'MemberExpression') return;

    const method = getMemberPropName(call.callee);
    if (!method) return;

    // Receiver MUST be event.origin (or alias); allowlist.includes(event.origin) is SAFE and skipped
    if (!isOriginExpression(call.callee.object, ctx.scope)) return;

    const isSearchNonLiteral =
      method === 'search' &&
      call.arguments[0] &&
      call.arguments[0].type !== 'SpreadElement' &&
      getStringLiteralValue(call.arguments[0]) === undefined &&
      !(call.arguments[0].type === 'Literal' && 'regex' in call.arguments[0]);

    if (!WEAK_ORIGIN_METHODS.has(method) && !isSearchNonLiteral) return;

    if (method === 'indexOf' && !isMeaningfulIndexOfCheck(call, walkCtx.ancestors)) {
      return;
    }

    const firstArg = call.arguments[0];
    const argStr =
      firstArg && firstArg.type !== 'SpreadElement'
        ? getStringLiteralValue(firstArg as Expression)
        : undefined;

    const line = getNodeLine(call, lineOffset);
    const column = getNodeColumn(call);
    const bypassExample = buildWeakBypassExample(method, argStr);
    const originHint = argStr
      ? argStr.startsWith('http')
        ? argStr
        : `https://${argStr}`
      : undefined;

    const hasCriticalSink = ctx.sinks.some(
      (s) => s.category === 'dom-xss' || s.category === 'state-action'
    );
    const severity =
      hasCriticalSink && ctx.reachability?.riskMultiplier === 'high'
        ? 'critical'
        : 'high';

    annotations.push({
      line,
      column,
      kind: 'origin-unsafe',
      label: `Weak origin check (.${method})`,
    });

    findings.push({
      ruleId: 'PP-002',
      title: `Weak origin check using String.prototype.${method}()`,
      severity,
      confidence: 'high',
      cwe: 'CWE-346',
      summary: `Origin validation calls \`event.origin.${method}(${argStr ? JSON.stringify(argStr) : '...'}) \`, which performs a partial match and can be bypassed with a crafted domain.`,
      evidence: {
        codeSnippet: extractCodeSnippet(ctx.sourceCode, call),
        line,
        column,
        bypassExample,
        ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
      },
      sinks: ctx.sinks,
      ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
      remediation: generateFix({ ruleId: 'PP-002', allowedOriginHint: originHint }),
      ...(ctx.helperResolved ? { helperResolved: true } : {}),
    });
  });

  return { findings, annotations };
}
