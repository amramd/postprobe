import type { BinaryExpression, CallExpression, Node as EstreeNode } from 'estree';
import type {
  CodeAnnotation,
  Finding,
  HeaderReachability,
  ParsedHandler,
  SinkFlow,
} from '../types.js';
import { getNodeColumn, getNodeLine, walkAst } from '../parser/js-parser.js';
import {
  collectBundleConstants,
  buildHandlerScope,
  isOriginExpression,
  type HandlerScope,
} from '../analysis/scope-tracker.js';
import { walkSinks } from '../analysis/sink-walker.js';
import { extractMessageSchema } from '../analysis/schema-extractor.js';
import { resolveOriginHelpers } from '../analysis/helper-resolver.js';
import {
  hasAnyOriginOrSourceCheck,
  inspectAllowlistMembershipCall,
} from './origin-ast-utils.js';
import { runRule001 } from './pp001-missing-origin.js';
import { runRule002 } from './pp002-weak-origin-match.js';
import { runRule003 } from './pp003-flawed-regex.js';
import { runRule004 } from './pp004-null-origin.js';
import { runRule005 } from './pp005-control-flow-bypass.js';
import { runStaticRule006 } from './pp006-wildcard-target.js';
import { runRule007 } from './pp007-unvalidated-source-reply.js';
import type { Program } from 'estree';

export interface EvaluateRulesInput {
  parsed: ParsedHandler;
  sourceCode: string;
  bundleSource?: string;
  bundleAst?: Program;
  reachability?: HeaderReachability;
  isSandboxed?: boolean;
  filePath?: string;
}

export interface EvaluateRulesOutput {
  findings: Finding[];
  sinks: SinkFlow[];
  annotations: CodeAnnotation[];
  schema: ReturnType<typeof extractMessageSchema>;
  helperResolved: boolean;
}

function collectStrictOriginAnnotations(
  bodyNode: EstreeNode,
  scope: HandlerScope,
  lineOffset: number,
  unsafeLines: Set<number>
): CodeAnnotation[] {
  const safeAnnotations: CodeAnnotation[] = [];
  walkAst(bodyNode, (node) => {
    if (node.type === 'BinaryExpression') {
      const bin = node as BinaryExpression;
      if (
        (bin.operator === '===' || bin.operator === '!==' || bin.operator === '==' || bin.operator === '!=') &&
        (isOriginExpression(bin.left, scope) || isOriginExpression(bin.right, scope))
      ) {
        const line = getNodeLine(bin, lineOffset);
        if (!unsafeLines.has(line)) {
          safeAnnotations.push({
            line,
            column: getNodeColumn(bin),
            kind: 'origin-safe',
            label: 'Strict origin comparison',
          });
        }
      }
    }
    if (node.type === 'CallExpression') {
      const call = node as CallExpression;
      const allowlist = inspectAllowlistMembershipCall(call, scope);
      if (allowlist && !allowlist.includesNull) {
        const line = getNodeLine(call, lineOffset);
        if (!unsafeLines.has(line)) {
          safeAnnotations.push({
            line,
            column: getNodeColumn(call),
            kind: 'origin-safe',
            label: 'Allowlist membership origin check',
          });
        }
      }
    }
  });
  return safeAnnotations;
}

export function evaluateListenerRules(input: EvaluateRulesInput): EvaluateRulesOutput {
  const bundleConstants = input.bundleAst
    ? collectBundleConstants(input.bundleAst)
    : undefined;
  const scope = buildHandlerScope(input.parsed, bundleConstants);
  const lineOffset = input.parsed.lineOffset;

  const sinkResult = walkSinks(input.parsed.bodyNode, scope, input.sourceCode, lineOffset);
  const schema = extractMessageSchema(input.parsed.bodyNode, scope);

  const helperOutcome = resolveOriginHelpers({
    bodyNode: input.parsed.bodyNode,
    scope,
    bundleSource: input.bundleSource,
    bundleAst: input.bundleAst,
    sinks: sinkResult.sinks,
    reachability: input.reachability,
    isSandboxed: input.isSandboxed,
    filePath: input.filePath,
  });

  const r002 = runRule002({
    bodyNode: input.parsed.bodyNode,
    scope,
    sourceCode: input.sourceCode,
    sinks: sinkResult.sinks,
    reachability: input.reachability,
    filePath: input.filePath,
    lineOffset,
  });

  const r003 = runRule003({
    bodyNode: input.parsed.bodyNode,
    scope,
    sourceCode: input.sourceCode,
    sinks: sinkResult.sinks,
    reachability: input.reachability,
    filePath: input.filePath,
    lineOffset,
  });

  const r004 = runRule004({
    bodyNode: input.parsed.bodyNode,
    scope,
    sourceCode: input.sourceCode,
    sinks: sinkResult.sinks,
    reachability: input.reachability,
    isSandboxed: input.isSandboxed,
    filePath: input.filePath,
    lineOffset,
  });

  const r005 = runRule005({
    bodyNode: input.parsed.bodyNode,
    scope,
    sourceCode: input.sourceCode,
    sinks: sinkResult.sinks,
    reachability: input.reachability,
    originHelperCalls: helperOutcome.helperCallNodes,
    filePath: input.filePath,
    lineOffset,
  });

  const r006 = runStaticRule006({
    astNode: input.parsed.bodyNode,
    sourceCode: input.sourceCode,
    scope,
    reachability: input.reachability,
    filePath: input.filePath,
    lineOffset,
  });

  const { hasOriginCheck, hasSourceCheck } = hasAnyOriginOrSourceCheck(
    input.parsed.bodyNode,
    scope
  );
  const hasResolvedStrictHelper = helperOutcome.results.some((h) => h.isStrictSafe);
  const hasResolvedAnyHelper = helperOutcome.results.some((h) => h.resolved);
  const helperFindings = helperOutcome.results.flatMap((h) => h.findings);

  const r001 = runRule001({
    bodyNode: input.parsed.bodyNode,
    sourceCode: input.sourceCode,
    readsEventData: sinkResult.readsEventData,
    hasNonTrivialAction: sinkResult.hasNonTrivialAction,
    isBenignTelemetryOnly: sinkResult.isBenignTelemetryOnly,
    hasOriginCheck,
    hasSourceCheck,
    hasResolvedStrictHelper: hasResolvedStrictHelper || hasResolvedAnyHelper,
    sinks: sinkResult.sinks,
    reachability: input.reachability,
    filePath: input.filePath,
    lineOffset,
  });

  const hasValidOriginGuard =
    (hasOriginCheck || hasResolvedStrictHelper) &&
    r002.findings.length === 0 &&
    r003.findings.length === 0 &&
    r004.findings.length === 0 &&
    r005.findings.length === 0 &&
    helperFindings.length === 0;

  const r007 = runRule007({
    bodyNode: input.parsed.bodyNode,
    scope,
    sourceCode: input.sourceCode,
    sinks: sinkResult.sinks,
    hasValidOriginGuard,
    reachability: input.reachability,
    filePath: input.filePath,
    lineOffset,
  });

  const findings: Finding[] = [
    ...r001,
    ...r002.findings,
    ...r003.findings,
    ...r004.findings,
    ...r005.findings,
    ...r006,
    ...r007.findings,
    ...helperFindings,
  ];

  const unsafeAnnotations = [
    ...r002.annotations,
    ...r003.annotations,
    ...r004.annotations,
    ...r005.annotations,
    ...r007.annotations,
  ];
  const unsafeLines = new Set(
    unsafeAnnotations.filter((a) => a.kind === 'origin-unsafe').map((a) => a.line)
  );
  const safeAnnotations = collectStrictOriginAnnotations(
    input.parsed.bodyNode,
    scope,
    lineOffset,
    unsafeLines
  );

  return {
    findings,
    sinks: sinkResult.sinks,
    annotations: [
      ...safeAnnotations,
      ...unsafeAnnotations,
      ...sinkResult.taintAnnotations,
    ],
    schema,
    helperResolved: hasResolvedAnyHelper,
  };
}

export {
  runRule001,
  runRule002,
  runRule003,
  runRule004,
  runRule005,
  runStaticRule006,
  runRule007,
};
export {
  analyzeOutgoingMessage,
  analyzeOutgoingMessage as runRuntimeRule006,
} from './pp006-wildcard-target.js';
