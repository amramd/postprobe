import type {
  BinaryExpression,
  BlockStatement,
  CallExpression,
  Expression,
  IfStatement,
  Node as EstreeNode,
  Statement,
  SwitchStatement,
  UnaryExpression,
} from 'estree';
import type { CodeAnnotation, Finding, HeaderReachability, SinkFlow } from '../types.js';
import {
  extractCodeSnippet,
  getNodeColumn,
  getNodeLine,
  walkAst,
} from '../parser/js-parser.js';
import { isDataExpression, isOriginExpression, type HandlerScope } from '../analysis/scope-tracker.js';
import { generateFix } from '../remediate/fix-generator.js';
import {
  blockUnconditionallyTerminates,
  getMemberPropName,
  inspectAllowlistMembershipCall,
  unwrapExpression,
} from './origin-ast-utils.js';

export interface Rule005Context {
  bodyNode: EstreeNode;
  scope: HandlerScope;
  sourceCode: string;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  originHelperCalls?: Set<CallExpression>;
  filePath?: string;
  lineOffset?: number;
}

function testUsesOrigin(
  test: Expression,
  scope: HandlerScope,
  originHelperCalls?: Set<CallExpression>
): boolean {
  let uses = false;
  walkAst(test, (n) => {
    if (isOriginExpression(n, scope)) uses = true;
    if (n.type === 'CallExpression' && originHelperCalls?.has(n as CallExpression)) uses = true;
  });
  return uses;
}

function classifyOriginGuardPolarity(
  test: Expression,
  scope: HandlerScope,
  originHelperCalls?: Set<CallExpression>
): 'negative' | 'positive' | 'unknown' {
  const clean = unwrapExpression(test);
  if (clean.type === 'UnaryExpression' && (clean as UnaryExpression).operator === '!') {
    const inner = unwrapExpression((clean as UnaryExpression).argument);
    if (testUsesOrigin(inner, scope, originHelperCalls)) {
      return 'negative';
    }
  }
  if (clean.type === 'BinaryExpression') {
    const bin = clean as BinaryExpression;
    if (
      (bin.operator === '!==' || bin.operator === '!=') &&
      (isOriginExpression(bin.left, scope) || isOriginExpression(bin.right, scope))
    ) {
      return 'negative';
    }
    if (
      (bin.operator === '===' || bin.operator === '==') &&
      (isOriginExpression(bin.left, scope) || isOriginExpression(bin.right, scope))
    ) {
      // Check for allowlist.indexOf(origin) === -1 -> negative guard
      if (
        bin.left.type === 'CallExpression' &&
        inspectAllowlistMembershipCall(bin.left, scope) &&
        bin.right.type === 'UnaryExpression' &&
        bin.right.operator === '-'
      ) {
        return 'negative';
      }
      return 'positive';
    }
  }
  if (clean.type === 'CallExpression') {
    if (
      inspectAllowlistMembershipCall(clean, scope) ||
      originHelperCalls?.has(clean) ||
      (clean.callee.type === 'MemberExpression' && getMemberPropName(clean.callee) === 'test')
    ) {
      if (testUsesOrigin(clean, scope, originHelperCalls)) {
        return 'positive';
      }
    }
  }
  if (clean.type === 'LogicalExpression') {
    if (clean.operator === '||') {
      // e.g. if (e.origin === 'null' || !ALLOWED.has(e.origin))
      const l = classifyOriginGuardPolarity(clean.left, scope, originHelperCalls);
      const r = classifyOriginGuardPolarity(clean.right, scope, originHelperCalls);
      if (l === 'negative' || r === 'negative') return 'negative';
    }
    if (clean.operator === '&&') {
      const l = classifyOriginGuardPolarity(clean.left, scope, originHelperCalls);
      const r = classifyOriginGuardPolarity(clean.right, scope, originHelperCalls);
      if (l === 'positive' || r === 'positive') return 'positive';
    }
  }
  return 'unknown';
}

function statementsUseEventData(stmts: Statement[], scope: HandlerScope): boolean {
  for (const stmt of stmts) {
    let used = false;
    walkAst(stmt, (n) => {
      if (n.type === 'ExpressionStatement' || n.type === 'VariableDeclaration' || n.type === 'AssignmentExpression' || n.type === 'CallExpression' || n.type === 'ReturnStatement') {
        if (isDataExpression(n as Expression, scope)) used = true;
      }
      if (n.type === 'MemberExpression' || n.type === 'Identifier') {
        if (isDataExpression(n as Expression, scope)) used = true;
      }
    });
    if (used) return true;
  }
  return false;
}

function checkStatementList(
  stmts: Statement[],
  ctx: Rule005Context,
  findings: Finding[],
  annotations: CodeAnnotation[]
): void {
  const lineOffset = ctx.lineOffset ?? 0;

  for (let i = 0; i < stmts.length; i++) {
    const stmt = stmts[i]!;
    if (stmt.type !== 'IfStatement') continue;
    const ifStmt = stmt as IfStatement;

    if (!testUsesOrigin(ifStmt.test, ctx.scope, ctx.originHelperCalls)) {
      continue;
    }

    const polarity = classifyOriginGuardPolarity(
      ifStmt.test,
      ctx.scope,
      ctx.originHelperCalls
    );
    const trailingStmts = stmts.slice(i + 1);
    const trailingUsesData = statementsUseEventData(trailingStmts, ctx.scope);

    // Case A: Negative guard `if (e.origin !== ALLOWED) { warn(); }` without return/throw falls through!
    if (
      polarity === 'negative' &&
      !blockUnconditionallyTerminates(ifStmt.consequent) &&
      !ifStmt.alternate &&
      trailingUsesData
    ) {
      const line = getNodeLine(ifStmt, lineOffset);
      const column = getNodeColumn(ifStmt);
      annotations.push({
        line,
        column,
        kind: 'origin-unsafe',
        label: 'Guard falls through (missing return/throw)',
      });
      findings.push({
        ruleId: 'PP-005',
        title: 'Ineffective origin guard falls through without return/throw',
        severity: ctx.sinks.some((s) => s.category === 'dom-xss' || s.category === 'state-action')
          ? 'critical'
          : 'high',
        confidence: 'high',
        cwe: 'CWE-345',
        summary:
          'The negative `event.origin` guard logs or handles mismatch without `return` or `throw`, allowing untrusted messages to fall through into subsequent `event.data` handling.',
        evidence: {
          codeSnippet: extractCodeSnippet(ctx.sourceCode, ifStmt),
          line,
          column,
          bypassExample: 'https://untrusted.example (triggers warning but continues execution)',
          ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
        },
        sinks: ctx.sinks,
        ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
        remediation: generateFix({ ruleId: 'PP-005' }),
      });
    }

    // Case B: Positive guard with unguarded `else` branch or trailing unguarded data consumption
    if (polarity === 'positive') {
      if (ifStmt.alternate && statementsUseEventData([ifStmt.alternate], ctx.scope)) {
        const line = getNodeLine(ifStmt.alternate, lineOffset);
        const column = getNodeColumn(ifStmt.alternate);
        annotations.push({
          line,
          column,
          kind: 'origin-unsafe',
          label: 'Unguarded else branch consumes event.data',
        });
        findings.push({
          ruleId: 'PP-005',
          title: 'Unguarded else branch consumes event.data after origin check',
          severity: 'high',
          confidence: 'high',
          cwe: 'CWE-345',
          summary:
            'The `else` branch executed on untrusted origins still accesses `event.data`.',
          evidence: {
            codeSnippet: extractCodeSnippet(ctx.sourceCode, ifStmt.alternate),
            line,
            column,
            bypassExample: 'https://untrusted.example',
            ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
          },
          sinks: ctx.sinks,
          ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
          remediation: generateFix({ ruleId: 'PP-005' }),
        });
      } else if (!blockUnconditionallyTerminates(ifStmt.consequent) && trailingUsesData && !ifStmt.alternate) {
        // Only flag if statements AFTER `if (origin === ALLOWED)` consume event.data unconditionally
        const line = getNodeLine(ifStmt, lineOffset);
        const column = getNodeColumn(ifStmt);
        annotations.push({
          line,
          column,
          kind: 'origin-unsafe',
          label: 'Code after positive origin check still accesses event.data',
        });
        findings.push({
          ruleId: 'PP-005',
          title: 'Control-flow bypass: event.data consumed outside positive origin guard',
          severity: 'high',
          confidence: 'high',
          cwe: 'CWE-345',
          summary:
            'An `if (event.origin === ...)` branch runs without returning, and subsequent statements outside the guard consume `event.data`.',
          evidence: {
            codeSnippet: extractCodeSnippet(ctx.sourceCode, ifStmt),
            line,
            column,
            bypassExample: 'https://untrusted.example',
            ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
          },
          sinks: ctx.sinks,
          ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
          remediation: generateFix({ ruleId: 'PP-005' }),
        });
      }
    }
  }
}

function hasPrecedingHandlerGuard(
  stmts: Statement[],
  switchIdx: number,
  scope: HandlerScope,
  originHelperCalls?: Set<CallExpression>
): boolean {
  for (let i = 0; i < switchIdx; i++) {
    const st = stmts[i]!;
    if (st.type === 'IfStatement') {
      if (
        testUsesOrigin(st.test, scope, originHelperCalls) &&
        blockUnconditionallyTerminates(st.consequent)
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * PP-005: Control-Flow Bypass / Ineffective Guard (CWE-345).
 */
export function runRule005(ctx: Rule005Context): {
  findings: Finding[];
  annotations: CodeAnnotation[];
} {
  const findings: Finding[] = [];
  const annotations: CodeAnnotation[] = [];
  const lineOffset = ctx.lineOffset ?? 0;

  if (ctx.bodyNode.type === 'BlockStatement') {
    const block = ctx.bodyNode as BlockStatement;
    checkStatementList(block.body, ctx, findings, annotations);
  }

  walkAst(ctx.bodyNode, (node) => {
    if (node.type === 'BlockStatement' && node !== ctx.bodyNode) {
      checkStatementList((node as BlockStatement).body, ctx, findings, annotations);
    }

    if (node.type === 'SwitchStatement') {
      const sw = node as SwitchStatement;
      // Check if top-level block already has an early-return origin guard before this switch
      if (ctx.bodyNode.type === 'BlockStatement') {
        const idx = (ctx.bodyNode as BlockStatement).body.indexOf(sw);
        if (
          idx > 0 &&
          hasPrecedingHandlerGuard(
            (ctx.bodyNode as BlockStatement).body,
            idx,
            ctx.scope,
            ctx.originHelperCalls
          )
        ) {
          return;
        }
      }

      const caseStats = sw.cases.map((c) => ({
        caseNode: c,
        checksOrigin: c.consequent.some((st) => {
          let hasOrigin = false;
          walkAst(st, (n) => {
            if (isOriginExpression(n, ctx.scope)) hasOrigin = true;
            if (n.type === 'CallExpression' && ctx.originHelperCalls?.has(n as CallExpression)) {
              hasOrigin = true;
            }
          });
          return hasOrigin;
        }),
        usesData: statementsUseEventData(c.consequent, ctx.scope),
      }));

      const someCheckOrigin = caseStats.some((cs) => cs.checksOrigin);
      const unguardedDataCases = caseStats.filter((cs) => !cs.checksOrigin && cs.usesData);

      if (someCheckOrigin && unguardedDataCases.length > 0) {
        const firstUnguarded = unguardedDataCases[0]!.caseNode;
        const line = getNodeLine(firstUnguarded, lineOffset);
        const column = getNodeColumn(firstUnguarded);
        annotations.push({
          line,
          column,
          kind: 'origin-unsafe',
          label: 'Switch case lacks origin validation',
        });
        findings.push({
          ruleId: 'PP-005',
          title: 'Partial origin check leaves switch branch unguarded',
          severity: 'high',
          confidence: 'high',
          cwe: 'CWE-345',
          summary:
            'Only some `switch` branches validate `event.origin`, leaving other `event.data`-consuming branches reachable from untrusted origins.',
          evidence: {
            codeSnippet: extractCodeSnippet(ctx.sourceCode, firstUnguarded),
            line,
            column,
            bypassExample: 'https://untrusted.example targeting unguarded switch case',
            ...(ctx.filePath ? { filePath: ctx.filePath } : {}),
          },
          sinks: ctx.sinks,
          ...(ctx.reachability ? { reachability: ctx.reachability } : {}),
          remediation: generateFix({ ruleId: 'PP-005' }),
        });
      }
    }
  });

  return { findings, annotations };
}
