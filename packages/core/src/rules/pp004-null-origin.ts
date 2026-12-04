import type { BinaryExpression, CallExpression, IfStatement, Node as EstreeNode } from 'estree';
import type { CodeAnnotation, Finding, HeaderReachability, SinkFlow } from '../types.js';
import {
  extractCodeSnippet,
  getNodeColumn,
  getNodeLine,
  walkAst,
} from '../parser/js-parser.js';
import { isOriginExpression, type HandlerScope } from '../analysis/scope-tracker.js';
import { generateFix } from '../remediate/fix-generator.js';
import {
  blockUnconditionallyTerminates,
  containsExplicitNullRejection,
  getStringLiteralValue,
  inspectAllowlistMembershipCall,
  isSelfOriginExpr,
} from './origin-ast-utils.js';

export interface Rule004Context {
  bodyNode: EstreeNode;
  scope: HandlerScope;
  sourceCode: string;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  isSandboxed?: boolean;
  filePath?: string;
  lineOffset?: number;
  helperResolved?: boolean;
}

function isInsideDefensiveNullRejection(
  binNode: BinaryExpression,
  ancestors: EstreeNode[]
): boolean {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const anc = ancestors[i];
    if (anc?.type === 'IfStatement') {
      const ifStmt = anc as IfStatement;
      if (blockUnconditionallyTerminates(ifStmt.consequent)) {
        // Check if this BinaryExpression is inside the `if (e.origin === 'null') return;` test
        let insideTest = false;
        walkAst(ifStmt.test, (n) => {
          if (n === binNode) insideTest = true;
        });
        if (insideTest) return true;
      }
    }
  }
  return false;
}

/**
 * PP-004: Null-Origin / Sandboxed Origin Pitfall (CWE-346).
 */
export function runRule004(ctx: Rule004Context): {
  findings: Finding[];
  annotations: CodeAnnotation[];
} {
  const findings: Finding[] = [];
  const annotations: CodeAnnotation[] = [];
  const lineOffset = ctx.lineOffset ?? 0;
  const hasNullRejection = containsExplicitNullRejection(ctx.bodyNode, ctx.scope);

  walkAst(ctx.bodyNode, (node, walkCtx) => {
    if (node.type === 'BinaryExpression') {
      const bin = node as BinaryExpression;
      const isPositiveEq = bin.operator === '===' || bin.operator === '==';
      const isAnyEq = isPositiveEq || bin.operator === '!==' || bin.operator === '!=';
      if (!isAnyEq) return;

      const leftIsOrigin = isOriginExpression(bin.left, ctx.scope);
      const rightIsOrigin = isOriginExpression(bin.right, ctx.scope);
      if (!leftIsOrigin && !rightIsOrigin) return;

      const other = leftIsOrigin ? bin.right : bin.left;
      const otherStr = getStringLiteralValue(other);

      // Case 1: Explicit trust of `"null"` origin (`e.origin === "null"` outside a defensive rejection guard)
      if (isPositiveEq && otherStr === 'null' && !isInsideDefensiveNullRejection(bin, walkCtx.ancestors)) {
        const line = getNodeLine(bin, lineOffset);
        const column = getNodeColumn(bin);
        annotations.push({
          line,
          column,
          kind: 'origin-unsafe',
          label: 'Trusts opaque "null" origin',
        });
        findings.push({
          ruleId: 'PP-004',
          title: 'Explicit trust of serialized "null" origin',
          severity: ctx.sinks.length > 0 ? 'high' : 'medium',
          confidence: 'high',
          cwe: 'CWE-346',
          summary:
            'The handler explicitly accepts `event.origin === "null"`, which any sandboxed iframe (`<iframe sandbox="allow-scripts">`) or `data:` URL can forge.',
          evidence: {
            codeSnippet: extractCodeSnippet(ctx.sourceCode, bin),
            line,
            column,
            bypassExample: '<iframe sandbox="allow-scripts" srcdoc="<script>parent.postMessage(...)</script>">',
            ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
          },
          sinks: ctx.sinks,
          ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
          remediation: generateFix({ ruleId: 'PP-004' }),
          ...(ctx.helperResolved ? { helperResolved: true } : {}),
        });
        return;
      }

      // Case 2: Comparing `e.origin === window.origin` / `location.origin` without guarding against "null"
      if (isSelfOriginExpr(other as BinaryExpression['right']) && !hasNullRejection) {
        const line = getNodeLine(bin, lineOffset);
        const column = getNodeColumn(bin);
        const sev = ctx.isSandboxed ? 'medium' : 'low';
        annotations.push({
          line,
          column,
          kind: 'origin-unsafe',
          label: 'Self-origin comparison without "null" guard',
        });
        findings.push({
          ruleId: 'PP-004',
          title: 'Self-origin comparison vulnerable to opaque "null" origin',
          severity: sev,
          confidence: ctx.isSandboxed ? 'high' : 'medium',
          cwe: 'CWE-346',
          summary:
            'Comparing `event.origin` against `window.origin` or `location.origin` without first rejecting `"null"` evaluates to true when both contexts have opaque `"null"` origins.',
          evidence: {
            codeSnippet: extractCodeSnippet(ctx.sourceCode, bin),
            line,
            column,
            bypassExample: 'Sandboxed iframe or data: URL where both origins serialize to "null"',
            ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
          },
          sinks: ctx.sinks,
          ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
          remediation: generateFix({ ruleId: 'PP-004' }),
          ...(ctx.helperResolved ? { helperResolved: true } : {}),
        });
      }
    }

    // Case 3: `"null"` present inside allowlist Array/Set
    if (node.type === 'CallExpression') {
      const call = node as CallExpression;
      const allowlist = inspectAllowlistMembershipCall(call, ctx.scope);
      if (allowlist?.includesNull) {
        const line = getNodeLine(call, lineOffset);
        const column = getNodeColumn(call);
        annotations.push({
          line,
          column,
          kind: 'origin-unsafe',
          label: 'Allowlist permits "null" origin',
        });
        findings.push({
          ruleId: 'PP-004',
          title: 'Origin allowlist includes "null" origin',
          severity: 'high',
          confidence: 'high',
          cwe: 'CWE-346',
          summary:
            'The origin allowlist explicitly includes `"null"`, permitting messages from sandboxed iframes and `data:` origins.',
          evidence: {
            codeSnippet: extractCodeSnippet(ctx.sourceCode, call),
            line,
            column,
            bypassExample: '<iframe sandbox="allow-scripts" srcdoc="...">',
            ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
          },
          sinks: ctx.sinks,
          ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
          remediation: generateFix({ ruleId: 'PP-004' }),
          ...(ctx.helperResolved ? { helperResolved: true } : {}),
        });
      }
    }
  });

  return { findings, annotations };
}
