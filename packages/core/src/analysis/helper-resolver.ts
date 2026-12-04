import type {
  AssignmentExpression,
  CallExpression,
  FunctionDeclaration,
  MemberExpression,
  MethodDefinition,
  Node as EstreeNode,
  Program,
  Property,
  PropertyDefinition,
  VariableDeclarator,
} from 'estree';
import type {
  CodeAnnotation,
  Finding,
  HeaderReachability,
  HelperResolutionResult,
  SinkFlow,
} from '../types.js';
import {
  buildParsedHandlerFromFunction,
  isFunctionNode,
  parseProgram,
  walkAst,
  type FunctionNode,
} from '../parser/js-parser.js';
import {
  buildHandlerScope,
  collectBundleConstants,
  isOriginExpression,
  type HandlerScope,
} from './scope-tracker.js';
import { getMemberPropName } from '../rules/origin-ast-utils.js';
import { runRule002 } from '../rules/pp002-weak-origin-match.js';
import { runRule003 } from '../rules/pp003-flawed-regex.js';
import { runRule004 } from '../rules/pp004-null-origin.js';
import { inspectAllowlistMembershipCall } from '../rules/origin-ast-utils.js';
import type { BinaryExpression } from 'estree';

interface HelperCandidate {
  callNode: CallExpression;
  helperName: string;
  passedFullEvent: boolean;
  argIndex: number;
}

function getCalleeName(callee: CallExpression['callee']): string | undefined {
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression') {
    return getMemberPropName(callee);
  }
  return undefined;
}

function findHelperCandidates(
  bodyNode: EstreeNode,
  scope: HandlerScope
): HelperCandidate[] {
  const candidates: HelperCandidate[] = [];

  walkAst(bodyNode, (node) => {
    if (node.type !== 'CallExpression') return;
    const call = node as CallExpression;
    const helperName = getCalleeName(call.callee);
    if (!helperName) return;

    // Skip built-in methods called directly on originExpr (e.g. e.origin.includes) or allowlists
    if (
      call.callee.type === 'MemberExpression' &&
      (isOriginExpression(call.callee.object, scope) ||
        inspectAllowlistMembershipCall(call, scope))
    ) {
      return;
    }

    // Skip regex.test(e.origin)
    if (helperName === 'test' || helperName === 'exec' || helperName === 'match' || helperName === 'search') {
      return;
    }

    for (let argIndex = 0; argIndex < call.arguments.length; argIndex++) {
      const arg = call.arguments[argIndex]!;
      if (arg.type === 'SpreadElement') continue;
      if (isOriginExpression(arg, scope)) {
        candidates.push({ callNode: call, helperName, passedFullEvent: false, argIndex });
        return;
      }
      if (arg.type === 'Identifier' && scope.eventVars.has(arg.name)) {
        candidates.push({ callNode: call, helperName, passedFullEvent: true, argIndex });
        return;
      }
    }
  });

  return candidates;
}

function findFunctionDefinitionInProgram(
  program: Program,
  name: string
): FunctionNode | undefined {
  let matched: FunctionNode | undefined;

  walkAst(program, (node, ctx) => {
    if (matched) {
      ctx.stop();
      return;
    }
    if (node.type === 'FunctionDeclaration') {
      const fn = node as FunctionDeclaration;
      if (fn.id?.name === name) {
        matched = fn;
        ctx.stop();
      }
      return;
    }
    if (node.type === 'VariableDeclarator') {
      const decl = node as VariableDeclarator;
      if (decl.id.type === 'Identifier' && decl.id.name === name && decl.init && isFunctionNode(decl.init)) {
        matched = decl.init;
        ctx.stop();
      }
      return;
    }
    if (node.type === 'MethodDefinition') {
      const md = node as MethodDefinition;
      if (
        !md.computed &&
        md.key.type === 'Identifier' &&
        md.key.name === name &&
        isFunctionNode(md.value)
      ) {
        matched = md.value;
        ctx.stop();
      }
      return;
    }
    if (node.type === 'PropertyDefinition' || (node as { type: string }).type === 'ClassProperty') {
      const pd = node as PropertyDefinition;
      if (
        !pd.computed &&
        pd.key.type === 'Identifier' &&
        pd.key.name === name &&
        pd.value &&
        isFunctionNode(pd.value)
      ) {
        matched = pd.value;
        ctx.stop();
      }
      return;
    }
    if (node.type === 'Property') {
      const prop = node as Property;
      if (
        !prop.computed &&
        prop.key.type === 'Identifier' &&
        prop.key.name === name &&
        isFunctionNode(prop.value)
      ) {
        matched = prop.value;
        ctx.stop();
      }
      return;
    }
    if (node.type === 'AssignmentExpression') {
      const assign = node as AssignmentExpression;
      if (
        assign.left.type === 'MemberExpression' &&
        getMemberPropName(assign.left as MemberExpression) === name &&
        isFunctionNode(assign.right)
      ) {
        matched = assign.right;
        ctx.stop();
      }
    }
  });

  return matched;
}

function hasStrictOriginComparisonInHelper(
  bodyNode: EstreeNode,
  scope: HandlerScope
): boolean {
  let hasStrict = false;
  walkAst(bodyNode, (node) => {
    if (node.type === 'BinaryExpression') {
      const bin = node as BinaryExpression;
      if (
        (bin.operator === '===' || bin.operator === '!==' || bin.operator === '==' || bin.operator === '!=') &&
        (isOriginExpression(bin.left, scope) || isOriginExpression(bin.right, scope))
      ) {
        hasStrict = true;
      }
    }
    if (node.type === 'CallExpression') {
      if (inspectAllowlistMembershipCall(node as CallExpression, scope)) {
        hasStrict = true;
      }
    }
  });
  return hasStrict;
}

export interface ResolveHelpersOptions {
  bodyNode: EstreeNode;
  scope: HandlerScope;
  bundleSource?: string;
  bundleAst?: Program;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  isSandboxed?: boolean;
  filePath?: string;
}

/**
 * Inter-procedurally resolve external origin-validation helpers inside the enclosing bundle/file AST.
 */
export function resolveOriginHelpers(opts: ResolveHelpersOptions): {
  results: HelperResolutionResult[];
  helperCallNodes: Set<CallExpression>;
  annotations: CodeAnnotation[];
} {
  const candidates = findHelperCandidates(opts.bodyNode, opts.scope);
  const helperCallNodes = new Set<CallExpression>(candidates.map((c) => c.callNode));
  const results: HelperResolutionResult[] = [];
  const annotations: CodeAnnotation[] = [];

  if (candidates.length === 0 || (!opts.bundleAst && !opts.bundleSource)) {
    return { results, helperCallNodes, annotations };
  }

  let program: Program;
  const sourceText = opts.bundleSource ?? '';
  try {
    program = opts.bundleAst ?? parseProgram(sourceText);
  } catch {
    return { results, helperCallNodes, annotations };
  }

  const bundleConstants = collectBundleConstants(program);

  for (const candidate of candidates) {
    const fnDef = findFunctionDefinitionInProgram(program, candidate.helperName);
    if (!fnDef) continue;

    const parsedHelper = buildParsedHandlerFromFunction(fnDef, program);
    const targetParam = fnDef.params[candidate.argIndex];
    const targetParamName =
      targetParam?.type === 'Identifier'
        ? targetParam.name
        : targetParam?.type === 'AssignmentPattern' && targetParam.left.type === 'Identifier'
          ? targetParam.left.name
          : undefined;

    if (candidate.passedFullEvent && targetParamName) {
      parsedHelper.eventParamName = targetParamName;
    }
    const helperScope = buildHandlerScope(parsedHelper, bundleConstants);
    if (!candidate.passedFullEvent && targetParamName) {
      helperScope.originVars.add(targetParamName);
    }

    const r002 = runRule002({
      bodyNode: parsedHelper.bodyNode,
      scope: helperScope,
      sourceCode: sourceText || candidate.helperName,
      sinks: opts.sinks,
      reachability: opts.reachability,
      filePath: opts.filePath,
      helperResolved: true,
    });
    const r003 = runRule003({
      bodyNode: parsedHelper.bodyNode,
      scope: helperScope,
      sourceCode: sourceText || candidate.helperName,
      sinks: opts.sinks,
      reachability: opts.reachability,
      filePath: opts.filePath,
      helperResolved: true,
    });
    const r004 = runRule004({
      bodyNode: parsedHelper.bodyNode,
      scope: helperScope,
      sourceCode: sourceText || candidate.helperName,
      sinks: opts.sinks,
      reachability: opts.reachability,
      isSandboxed: opts.isSandboxed,
      filePath: opts.filePath,
      helperResolved: true,
    });

    const helperFindings: Finding[] = [
      ...r002.findings,
      ...r003.findings,
      ...r004.findings,
    ];
    annotations.push(...r002.annotations, ...r003.annotations, ...r004.annotations);

    const hasStrict =
      r003.hasSafeRegexGuard ||
      hasStrictOriginComparisonInHelper(parsedHelper.bodyNode, helperScope);

    const isStrictSafe = helperFindings.length === 0 && hasStrict;
    let checkType: HelperResolutionResult['checkType'] = 'unknown';
    if (r002.findings.length > 0) checkType = 'weak-match';
    else if (r003.findings.length > 0) checkType = 'flawed-regex';
    else if (r004.findings.length > 0) checkType = 'null-origin';
    else if (isStrictSafe) checkType = 'strict';

    results.push({
      resolved: true,
      helperName: candidate.helperName,
      isStrictSafe,
      findings: helperFindings,
      checkType,
    });
  }

  return { results, helperCallNodes, annotations };
}
