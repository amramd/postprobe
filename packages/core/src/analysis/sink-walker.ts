import type {
  AssignmentExpression,
  CallExpression,
  Expression,
  MemberExpression,
  NewExpression,
  Node as EstreeNode,
  ObjectExpression,
} from 'estree';
import type { CodeAnnotation, SinkCategory, SinkFlow } from '../types.js';
import {
  extractCodeSnippet,
  getNodeColumn,
  getNodeLine,
  walkAst,
} from '../parser/js-parser.js';
import {
  getMemberChainPath,
  isDataExpression,
  type HandlerScope,
} from './scope-tracker.js';
import { inspectPayloadExpressionSensitivity } from './sensitive.js';

export interface SinkWalkResult {
  sinks: SinkFlow[];
  readsEventData: boolean;
  hasNonTrivialAction: boolean;
  isBenignTelemetryOnly: boolean;
  taintAnnotations: CodeAnnotation[];
}

function getPropName(mem: MemberExpression): string | undefined {
  if (!mem.computed && mem.property.type === 'Identifier') return mem.property.name;
  if (mem.computed && mem.property.type === 'Literal' && typeof mem.property.value === 'string') {
    return mem.property.value;
  }
  return undefined;
}

function getMemberObjectHint(expr: Expression): string | undefined {
  if (expr.type === 'Identifier') return expr.name;
  if (expr.type === 'MemberExpression') return getPropName(expr);
  return undefined;
}

function formatTaintedSource(expr: Expression, scope: HandlerScope): string[] {
  const path = getMemberChainPath(expr, scope);
  if (path !== undefined) {
    return [path.length === 0 ? 'event.data' : `event.data.${path.join('.')}`];
  }
  const found = new Set<string>();
  walkAst(expr, (node) => {
    if (node.type === 'MemberExpression' || node.type === 'Identifier') {
      const p = getMemberChainPath(node as Expression, scope);
      if (p !== undefined) {
        found.add(p.length === 0 ? 'event.data' : `event.data.${p.join('.')}`);
      }
    }
  });
  return found.size > 0 ? [...found] : ['event.data'];
}

function isConsoleCall(call: CallExpression): boolean {
  if (call.callee.type !== 'MemberExpression') return false;
  return (
    call.callee.object.type === 'Identifier' && call.callee.object.name === 'console'
  );
}

function classifyAssignmentSink(
  left: AssignmentExpression['left'],
  right: Expression,
  scope: HandlerScope
): { category: SinkCategory; sinkName: string; taintedExpr: Expression } | undefined {
  if (left.type === 'Identifier' && left.name === 'location') {
    if (isDataExpression(right, scope)) {
      return { category: 'navigation', sinkName: 'location', taintedExpr: right };
    }
    return undefined;
  }

  if (left.type !== 'MemberExpression') return undefined;
  const prop = getPropName(left);
  if (!prop) return undefined;

  if ((prop === 'innerHTML' || prop === 'outerHTML' || prop === 'srcdoc') && isDataExpression(right, scope)) {
    return { category: 'dom-xss', sinkName: prop, taintedExpr: right };
  }
  if (prop === 'src' && isDataExpression(right, scope)) {
    const targetHint = getMemberObjectHint(left.object as Expression)?.toLowerCase() ?? '';
    if (
      targetHint.includes('script') ||
      targetHint.includes('iframe') ||
      targetHint.includes('frame') ||
      targetHint === 'el' ||
      targetHint === 'node'
    ) {
      return { category: 'dom-xss', sinkName: `${targetHint}.src`, taintedExpr: right };
    }
    return { category: 'dom-xss', sinkName: 'element.src', taintedExpr: right };
  }
  if (
    prop === 'href' &&
    isDataExpression(right, scope) &&
    (getMemberObjectHint(left.object as Expression) === 'location' ||
      (left.object.type === 'MemberExpression' &&
        getPropName(left.object) === 'location'))
  ) {
    return { category: 'navigation', sinkName: 'location.href', taintedExpr: right };
  }
  if (
    prop === 'cookie' &&
    left.object.type === 'Identifier' &&
    left.object.name === 'document' &&
    isDataExpression(right, scope)
  ) {
    return { category: 'storage', sinkName: 'document.cookie', taintedExpr: right };
  }
  return undefined;
}

function classifyCallSink(
  call: CallExpression,
  scope: HandlerScope
): { category: SinkCategory; sinkName: string; taintedExpr?: Expression } | undefined {
  const args = call.arguments.filter((a): a is Expression => a.type !== 'SpreadElement');

  if (call.callee.type === 'Identifier') {
    const name = call.callee.name;
    if (name === 'eval' || name === 'Function') {
      const tainted = args.find((a) => isDataExpression(a, scope));
      if (tainted) return { category: 'dom-xss', sinkName: name, taintedExpr: tainted };
    }
    if ((name === 'setTimeout' || name === 'setInterval') && args[0]) {
      const first = args[0];
      if (
        first.type !== 'FunctionExpression' &&
        first.type !== 'ArrowFunctionExpression' &&
        isDataExpression(first, scope)
      ) {
        return { category: 'dom-xss', sinkName: name, taintedExpr: first };
      }
    }
    if (name === 'fetch' && args.some((a) => isDataExpression(a, scope))) {
      return {
        category: 'state-action',
        sinkName: 'fetch',
        taintedExpr: args.find((a) => isDataExpression(a, scope)),
      };
    }
    if (name === 'axios' && args.some((a) => isDataExpression(a, scope))) {
      return {
        category: 'state-action',
        sinkName: 'axios',
        taintedExpr: args.find((a) => isDataExpression(a, scope)),
      };
    }
  }

  if (call.callee.type === 'MemberExpression') {
    const prop = getPropName(call.callee);
    const objHint = getMemberObjectHint(call.callee.object as Expression);

    if (prop === 'insertAdjacentHTML' && args[1] && isDataExpression(args[1], scope)) {
      return { category: 'dom-xss', sinkName: 'insertAdjacentHTML', taintedExpr: args[1] };
    }
    if ((prop === 'write' || prop === 'writeln') && objHint === 'document') {
      const tainted = args.find((a) => isDataExpression(a, scope));
      if (tainted) return { category: 'dom-xss', sinkName: `document.${prop}`, taintedExpr: tainted };
    }
    if (prop === 'html' && args[0] && isDataExpression(args[0], scope)) {
      return { category: 'dom-xss', sinkName: 'jQuery.html', taintedExpr: args[0] };
    }
    if ((prop === 'assign' || prop === 'replace') && objHint === 'location' && args[0] && isDataExpression(args[0], scope)) {
      return { category: 'navigation', sinkName: `location.${prop}`, taintedExpr: args[0] };
    }
    if (prop === 'open' && objHint === 'window' && args[0] && isDataExpression(args[0], scope)) {
      return { category: 'navigation', sinkName: 'window.open', taintedExpr: args[0] };
    }
    if (
      (prop === 'setItem' && (objHint === 'localStorage' || objHint === 'sessionStorage')) &&
      args.some((a) => isDataExpression(a, scope))
    ) {
      return {
        category: 'storage',
        sinkName: `${objHint}.setItem`,
        taintedExpr: args.find((a) => isDataExpression(a, scope)),
      };
    }
    if (
      objHint === 'axios' &&
      prop &&
      ['get', 'post', 'put', 'delete', 'patch', 'request'].includes(prop) &&
      args.some((a) => isDataExpression(a, scope))
    ) {
      return {
        category: 'state-action',
        sinkName: `axios.${prop}`,
        taintedExpr: args.find((a) => isDataExpression(a, scope)),
      };
    }
    if (prop === 'submit') {
      return { category: 'state-action', sinkName: 'form.submit' };
    }
    if (
      (prop === 'open' || prop === 'send') &&
      objHint &&
      objHint.toLowerCase().includes('xhr') &&
      args.some((a) => isDataExpression(a, scope))
    ) {
      return {
        category: 'state-action',
        sinkName: `XMLHttpRequest.${prop}`,
        taintedExpr: args.find((a) => isDataExpression(a, scope)),
      };
    }
    if (prop === 'postMessage' && args[0]) {
      const sensitivity = inspectPayloadExpressionSensitivity(args[0]);
      if (sensitivity.isSensitive || isDataExpression(args[0], scope)) {
        return {
          category: 'data-disclosure',
          sinkName: 'postMessage',
          taintedExpr: args[0],
        };
      }
    }
  }

  return undefined;
}

function isBenignTelemetryIdentifier(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.includes('resize') ||
    lower.includes('height') ||
    lower.includes('width') ||
    lower.includes('ping') ||
    lower.includes('pong') ||
    lower.includes('telemetry') ||
    lower.includes('metrics')
  );
}

/**
 * Walk a parsed listener AST to find tainted data sinks and non-trivial actions.
 */
export function walkSinks(
  bodyNode: EstreeNode,
  scope: HandlerScope,
  sourceCode: string,
  lineOffset = 0
): SinkWalkResult {
  const sinks: SinkFlow[] = [];
  const taintAnnotations: CodeAnnotation[] = [];
  let readsEventData = scope.dataVars.size > 0;
  let hasExternalCallOrMutation = false;
  let hasOnlyTelemetryOrConsole = true;

  walkAst(bodyNode, (node) => {
    if (node.type === 'MemberExpression' || node.type === 'Identifier') {
      if (getMemberChainPath(node as Expression, scope) !== undefined) {
        readsEventData = true;
        taintAnnotations.push({
          line: getNodeLine(node, lineOffset),
          column: getNodeColumn(node),
          kind: 'taint',
          label: 'Tainted event.data reference',
        });
      }
    }

    if (node.type === 'AssignmentExpression') {
      const assign = node as AssignmentExpression;
      const sink = classifyAssignmentSink(assign.left, assign.right, scope);
      if (sink) {
        const line = getNodeLine(assign, lineOffset);
        sinks.push({
          category: sink.category,
          sinkName: sink.sinkName,
          expression: extractCodeSnippet(sourceCode, assign),
          line,
          taintedFrom: formatTaintedSource(sink.taintedExpr, scope),
        });
        taintAnnotations.push({
          line,
          column: getNodeColumn(assign),
          kind: 'sink',
          label: `Sink (${sink.category}): ${sink.sinkName}`,
        });
        hasExternalCallOrMutation = true;
        hasOnlyTelemetryOrConsole = false;
      } else if (isDataExpression(assign.right, scope)) {
        hasExternalCallOrMutation = true;
        const leftText = extractCodeSnippet(sourceCode, assign.left);
        if (!isBenignTelemetryIdentifier(leftText)) {
          hasOnlyTelemetryOrConsole = false;
        }
      }
    }

    if (node.type === 'Property') {
      // Detect React dangerouslySetInnerHTML: { __html: event.data.html }
      if (
        !node.computed &&
        node.key.type === 'Identifier' &&
        node.key.name === 'dangerouslySetInnerHTML' &&
        node.value.type === 'ObjectExpression'
      ) {
        const obj = node.value as ObjectExpression;
        for (const innerProp of obj.properties) {
          if (
            innerProp.type === 'Property' &&
            innerProp.key.type === 'Identifier' &&
            innerProp.key.name === '__html' &&
            isDataExpression(innerProp.value as Expression, scope)
          ) {
            const line = getNodeLine(node, lineOffset);
            sinks.push({
              category: 'dom-xss',
              sinkName: 'dangerouslySetInnerHTML',
              expression: extractCodeSnippet(sourceCode, node),
              line,
              taintedFrom: formatTaintedSource(innerProp.value as Expression, scope),
            });
            taintAnnotations.push({
              line,
              column: getNodeColumn(node),
              kind: 'sink',
              label: 'Sink (dom-xss): dangerouslySetInnerHTML',
            });
            hasExternalCallOrMutation = true;
            hasOnlyTelemetryOrConsole = false;
          }
        }
      }
    }

    if (node.type === 'NewExpression') {
      const ne = node as NewExpression;
      if (
        ne.callee.type === 'Identifier' &&
        ne.callee.name === 'Function' &&
        ne.arguments.some((a) => a.type !== 'SpreadElement' && isDataExpression(a, scope))
      ) {
        const line = getNodeLine(ne, lineOffset);
        sinks.push({
          category: 'dom-xss',
          sinkName: 'new Function',
          expression: extractCodeSnippet(sourceCode, ne),
          line,
          taintedFrom: ['event.data'],
        });
        taintAnnotations.push({
          line,
          column: getNodeColumn(ne),
          kind: 'sink',
          label: 'Sink (dom-xss): new Function',
        });
        hasExternalCallOrMutation = true;
        hasOnlyTelemetryOrConsole = false;
      }
    }

    if (node.type === 'CallExpression') {
      const call = node as CallExpression;
      if (isConsoleCall(call)) {
        return;
      }

      const sink = classifyCallSink(call, scope);
      if (sink) {
        const line = getNodeLine(call, lineOffset);
        sinks.push({
          category: sink.category,
          sinkName: sink.sinkName,
          expression: extractCodeSnippet(sourceCode, call),
          line,
          taintedFrom: sink.taintedExpr
            ? formatTaintedSource(sink.taintedExpr, scope)
            : ['event.data'],
        });
        taintAnnotations.push({
          line,
          column: getNodeColumn(call),
          kind: 'sink',
          label: `Sink (${sink.category}): ${sink.sinkName}`,
        });
        hasExternalCallOrMutation = true;
        hasOnlyTelemetryOrConsole = false;
        return;
      }

      // Non-console function call receiving event.data
      const usesData = call.arguments.some(
        (arg) => arg.type !== 'SpreadElement' && isDataExpression(arg, scope)
      );
      if (usesData) {
        const calleeText = extractCodeSnippet(sourceCode, call.callee);
        if (calleeText !== 'JSON.parse' && calleeText !== 'JSON.stringify') {
          hasExternalCallOrMutation = true;
          if (!isBenignTelemetryIdentifier(calleeText)) {
            hasOnlyTelemetryOrConsole = false;
          }
        }
      }
    }
  });

  // Deduplicate sink entries at same line + sinkName
  const dedupedSinks: SinkFlow[] = [];
  const seen = new Set<string>();
  for (const s of sinks) {
    const key = `${s.line}:${s.sinkName}`;
    if (!seen.has(key)) {
      seen.add(key);
      dedupedSinks.push(s);
    }
  }

  return {
    sinks: dedupedSinks,
    readsEventData,
    hasNonTrivialAction: dedupedSinks.length > 0 || (hasExternalCallOrMutation && !hasOnlyTelemetryOrConsole),
    isBenignTelemetryOnly: dedupedSinks.length === 0 && hasOnlyTelemetryOrConsole,
    taintAnnotations,
  };
}
