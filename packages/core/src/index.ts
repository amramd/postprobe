import type {
  AssignmentExpression,
  CallExpression,
  ClassDeclaration,
  ClassExpression,
  Expression,
  FunctionDeclaration,
  Identifier,
  MethodDefinition,
  Node as EstreeNode,
  Program,
  Property,
  PropertyDefinition,
  VariableDeclarator,
} from 'estree';
import type {
  AnalyzeListenerOptions,
  BundleAnalysisResult,
  CapturedListener,
  CapturedOutgoingMessage,
  Finding,
  ListenerAnalysisResult,
  OutgoingAnalysisResult,
  RawHttpHeaders,
} from './types.js';
import {
  buildParsedHandlerFromFunction,
  extractCodeSnippet,
  isFunctionNode,
  parseHandlerSource,
  parseProgram,
  walkAst,
  type FunctionNode,
} from './parser/js-parser.js';
import {
  extractInlineSourceMap,
  resolveOriginalPosition,
} from './parser/sourcemap.js';
import { analyzeHeaders } from './analysis/reachability.js';
import { classifyNoise } from './analysis/noise-db.js';
import { collectBundleConstants } from './analysis/scope-tracker.js';
import { evaluateListenerRules, analyzeOutgoingMessage, runStaticRule006 } from './rules/index.js';
import { getMemberPropName, getStringLiteralValue } from './rules/origin-ast-utils.js';

export * from './types.js';
export {
  parseHandlerSource,
  parseProgram,
  walkAst,
  buildParsedHandlerFromFunction,
  isFunctionNode,
  extractCodeSnippet,
} from './parser/js-parser.js';
export { inspectOriginRegex } from './parser/regex-parser.js';
export {
  extractInlineSourceMap,
  extractExternalSourceMapUrl,
  resolveOriginalPosition,
} from './parser/sourcemap.js';
export { analyzeHeaders } from './analysis/reachability.js';
export { classifyNoise } from './analysis/noise-db.js';
export {
  buildHandlerScope,
  collectBundleConstants,
  isOriginExpression,
  isDataExpression,
  isSourceExpression,
} from './analysis/scope-tracker.js';
export { walkSinks } from './analysis/sink-walker.js';
export { extractMessageSchema } from './analysis/schema-extractor.js';
export { resolveOriginHelpers } from './analysis/helper-resolver.js';
export { evaluateListenerRules } from './rules/index.js';
export { generateFix } from './remediate/fix-generator.js';
export { toSarif } from './remediate/sarif.js';
export { toMarkdownReport } from './remediate/markdown.js';
export { generateTestStub } from './remediate/test-stub.js';

const EMPTY_SCHEMA = {
  properties: {},
  requiresJsonParse: false,
  branches: [],
  typescriptInterface: 'export interface PostMessagePayload {\n  [key: string]: unknown;\n}',
};

/**
 * Analyze a single captured listener (from browser runtime, Caido, or standalone source string).
 */
export function analyzeListener(
  input: CapturedListener | string,
  options: AnalyzeListenerOptions = {}
): ListenerAnalysisResult {
  const listener = typeof input === 'string' ? options.listener : input;
  const sourceCode = typeof input === 'string' ? input : input.sourceCode;
  const lineOffset = options.lineOffset ?? (listener?.line ? Math.max(0, listener.line - 1) : 0);

  const reachability = options.headers ? analyzeHeaders(options.headers) : undefined;
  const noise =
    options.noiseCheck === false
      ? { isNoise: false }
      : classifyNoise(sourceCode, options.scriptUrl ?? listener?.scriptUrl, listener?.frameUrl);

  const parsed = parseHandlerSource(sourceCode, lineOffset);

  if (parsed.unparseable) {
    return {
      ...(listener ? { listener } : {}),
      findings: [],
      sinks: [],
      schema: EMPTY_SCHEMA,
      noise,
      ...(reachability ? { reachability } : {}),
      unparseable: parsed.unparseable,
      annotations: [],
    };
  }

  let bundleAst = options.bundleAst;
  if (!bundleAst && options.bundleSource) {
    try {
      bundleAst = parseProgram(options.bundleSource);
    } catch {
      bundleAst = undefined;
    }
  }

  const evaluated = evaluateListenerRules({
    parsed,
    sourceCode,
    bundleSource: options.bundleSource,
    bundleAst,
    reachability,
    isSandboxed: options.isSandboxed,
    filePath: options.filePath ?? options.scriptUrl ?? listener?.scriptUrl,
  });

  // MessagePort events always have event.origin === "" per the HTML Living Standard;
  // capability transfer (not origin string matching) authenticates MessagePort senders.
  const filteredFindings =
    listener?.registrationType === 'messagePort'
      ? evaluated.findings.filter((f) => f.ruleId !== 'PP-001')
      : evaluated.findings;

  const effectiveSourceMap =
    options.sourceMap ??
    (options.bundleSource ? extractInlineSourceMap(options.bundleSource) : undefined);

  let originalLocation: ListenerAnalysisResult['originalLocation'];
  if (effectiveSourceMap && listener?.line) {
    const pos = resolveOriginalPosition(
      effectiveSourceMap,
      listener.line,
      listener.column ?? 0
    );
    if (pos) {
      originalLocation = {
        source: pos.source,
        line: pos.line,
        column: pos.column,
      };
    }
  }

  return {
    ...(listener ? { listener } : {}),
    findings: filteredFindings,
    sinks: evaluated.sinks,
    schema: evaluated.schema,
    noise,
    ...(reachability ? { reachability } : {}),
    annotations: evaluated.annotations,
    helperResolved: evaluated.helperResolved,
    ...(originalLocation ? { originalLocation } : {}),
  };
}

/**
 * Analyze a runtime CapturedOutgoingMessage for PP-006 wildcard sensitive exposure.
 */
export function analyzeOutgoing(
  message: CapturedOutgoingMessage,
  headers?: RawHttpHeaders
): OutgoingAnalysisResult {
  const reachability = headers ? analyzeHeaders(headers) : undefined;
  const findings = analyzeOutgoingMessage(message, reachability);
  return {
    message,
    findings,
  };
}

function findNamedFunctionInNode(root: EstreeNode, name: string): FunctionNode | undefined {
  let found: FunctionNode | undefined;
  walkAst(root, (node, ctx) => {
    if (found) {
      ctx.stop();
      return;
    }
    if (node.type === 'FunctionDeclaration' && (node as FunctionDeclaration).id?.name === name) {
      found = node as FunctionDeclaration;
      ctx.stop();
      return;
    }
    if (node.type === 'VariableDeclarator') {
      const decl = node as VariableDeclarator;
      if (decl.id.type === 'Identifier' && decl.id.name === name && decl.init) {
        if (isFunctionNode(decl.init)) {
          found = decl.init;
          ctx.stop();
          return;
        }
        // Handle `const bound = handler.bind(this)`
        if (
          decl.init.type === 'CallExpression' &&
          decl.init.callee.type === 'MemberExpression' &&
          getMemberPropName(decl.init.callee) === 'bind'
        ) {
          const inner = resolveHandlerExpression(decl.init.callee.object as Expression, root);
          if (inner) {
            found = inner;
            ctx.stop();
            return;
          }
        }
      }
    }
    if (node.type === 'MethodDefinition') {
      const md = node as MethodDefinition;
      if (!md.computed && md.key.type === 'Identifier' && md.key.name === name && isFunctionNode(md.value)) {
        found = md.value;
        ctx.stop();
        return;
      }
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
        found = pd.value;
        ctx.stop();
        return;
      }
    }
    if (node.type === 'Property') {
      const prop = node as Property;
      if (!prop.computed && prop.key.type === 'Identifier' && prop.key.name === name && isFunctionNode(prop.value)) {
        found = prop.value;
        ctx.stop();
        return;
      }
    }
    if (node.type === 'AssignmentExpression') {
      const assign = node as AssignmentExpression;
      if (
        assign.left.type === 'MemberExpression' &&
        getMemberPropName(assign.left) === name &&
        isFunctionNode(assign.right)
      ) {
        found = assign.right;
        ctx.stop();
      }
    }
  });
  return found;
}

const NON_WINDOW_CONSTRUCTORS = new Set([
  'Worker',
  'SharedWorker',
  'WebSocket',
  'EventSource',
  'BroadcastChannel',
  'MessageChannel',
  'RTCPeerConnection',
]);

const NON_WINDOW_RECEIVER_TOKENS = [
  'worker',
  'socket',
  'websocket',
  'eventsource',
  'broadcastchannel',
  'channelport',
  'messageport',
  'datachannel',
  'rtcchannel',
  'port',
  'ws',
  'sse',
  'channel',
];

function extractReceiverTailName(expr: Expression): string | undefined {
  if (expr.type === 'Identifier') return expr.name;
  if (expr.type === 'MemberExpression') return getMemberPropName(expr);
  return undefined;
}

function isNonWindowChannelName(name: string): boolean {
  const lower = name.toLowerCase();
  return NON_WINDOW_RECEIVER_TOKENS.some(
    (tok) => lower === tok || lower.endsWith(tok) || lower.startsWith(`${tok}_`)
  );
}

function isDedicatedWorkerContext(program: Program, filePath?: string): boolean {
  const lowerPath = (filePath ?? '').toLowerCase();
  if (
    lowerPath.includes('.worker.') ||
    lowerPath.includes('-worker.') ||
    lowerPath.includes('_worker.') ||
    lowerPath.includes('/workers/') ||
    lowerPath.includes('\\workers\\')
  ) {
    return true;
  }

  let workerSignal = false;
  let hasWindowRef = false;
  walkAst(program, (node) => {
    if (node.type === 'Identifier' && node.name === 'window') {
      hasWindowRef = true;
    }
    if (
      node.type === 'ClassDeclaration' &&
      node.superClass?.type === 'Identifier' &&
      node.superClass.name === 'AudioWorkletProcessor'
    ) {
      workerSignal = true;
    }
    if (
      node.type === 'CallExpression' &&
      node.callee.type === 'MemberExpression' &&
      node.callee.object.type === 'Identifier' &&
      node.callee.object.name === 'self' &&
      getMemberPropName(node.callee) === 'postMessage'
    ) {
      workerSignal = true;
    }
  });

  return workerSignal && !hasWindowRef;
}

function collectNonWindowReceivers(program: Program): Set<string> {
  const receivers = new Set<string>();
  const registerTargetName = (target: Expression | null | undefined, init: Expression | null | undefined) => {
    if (!target || !init) return;
    const targetName = extractReceiverTailName(target);
    if (!targetName) return;

    if (init.type === 'NewExpression' && init.callee.type === 'Identifier') {
      if (NON_WINDOW_CONSTRUCTORS.has(init.callee.name)) {
        receivers.add(targetName);
      }
    } else if (init.type === 'CallExpression' && init.callee.type === 'Identifier') {
      const fnName = init.callee.name.toLowerCase();
      if (fnName.includes('socket') || fnName.includes('worker') || fnName.includes('eventsource')) {
        receivers.add(targetName);
      }
    } else if (init.type === 'MemberExpression') {
      // e.g. event.ports[0] or channel.port1 / channel.port2
      const prop = getMemberPropName(init);
      if (prop === 'port1' || prop === 'port2') {
        receivers.add(targetName);
      }
      if (
        init.computed &&
        init.object.type === 'MemberExpression' &&
        getMemberPropName(init.object) === 'ports'
      ) {
        receivers.add(targetName);
      }
    }
  };

  walkAst(program, (node) => {
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
      registerTargetName(node.id, node.init);
    }
    if (node.type === 'AssignmentExpression' && (node.left.type === 'Identifier' || node.left.type === 'MemberExpression')) {
      registerTargetName(node.left, node.right);
    }
  });

  return receivers;
}

function isWindowPostMessageTarget(
  receiver: Expression | null,
  nonWindowReceivers: Set<string>,
  isWorkerCtx: boolean
): boolean {
  if (receiver === null) {
    // Bare `addEventListener('message', ...)`
    return !isWorkerCtx;
  }
  if (receiver.type === 'Identifier') {
    const name = receiver.name;
    if (name === 'window' || name === 'globalThis' || name === 'top' || name === 'parent') {
      return true;
    }
    if (name === 'self') {
      return !isWorkerCtx;
    }
    if (nonWindowReceivers.has(name) || isNonWindowChannelName(name)) {
      return false;
    }
    return !isWorkerCtx;
  }
  if (receiver.type === 'MemberExpression') {
    const tail = getMemberPropName(receiver);
    if (tail && (nonWindowReceivers.has(tail) || isNonWindowChannelName(tail))) {
      return false;
    }
    if (tail === 'contentWindow' || tail === 'ownerWindow' || tail === 'window') {
      return true;
    }
    return !isWorkerCtx;
  }
  return !isWorkerCtx;
}

function findEnclosingClass(ancestors: EstreeNode[]): ClassDeclaration | ClassExpression | undefined {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const anc = ancestors[i];
    if (anc && (anc.type === 'ClassDeclaration' || anc.type === 'ClassExpression')) {
      return anc as ClassDeclaration | ClassExpression;
    }
  }
  return undefined;
}

function resolveHandlerExpression(
  expr: Expression,
  program: EstreeNode,
  enclosingClass?: ClassDeclaration | ClassExpression
): FunctionNode | undefined {
  if (isFunctionNode(expr)) return expr;
  if (expr.type === 'Identifier') {
    return findNamedFunctionInNode(program, (expr as Identifier).name);
  }
  if (
    expr.type === 'CallExpression' &&
    expr.callee.type === 'MemberExpression' &&
    getMemberPropName(expr.callee) === 'bind'
  ) {
    return resolveHandlerExpression(expr.callee.object as Expression, program, enclosingClass);
  }
  if (expr.type === 'MemberExpression') {
    const propName = getMemberPropName(expr);
    if (propName) {
      if (expr.object.type === 'ThisExpression' && enclosingClass) {
        const classMatch = findNamedFunctionInNode(enclosingClass, propName);
        if (classMatch) return classMatch;
      }
      return findNamedFunctionInNode(program, propName);
    }
  }
  return undefined;
}

export interface AnalyzeBundleOptions {
  bundleAst?: Program;
  filePath?: string;
  headers?: RawHttpHeaders;
  isSandboxed?: boolean;
}

/**
 * Analyze a full JavaScript file or bundle AST for message listeners and outgoing postMessage calls.
 */
export function analyzeBundle(
  source: string,
  options: AnalyzeBundleOptions = {}
): BundleAnalysisResult {
  let program: Program;
  try {
    program = options.bundleAst ?? parseProgram(source);
  } catch {
    return {
      listenersAnalyzed: 0,
      outgoingAnalyzed: 0,
      findings: [],
      listenerResults: [],
      outgoingResults: [],
    };
  }

  const reachability = options.headers ? analyzeHeaders(options.headers) : undefined;
  const nonWindowReceivers = collectNonWindowReceivers(program);
  const isWorkerCtx = isDedicatedWorkerContext(program, options.filePath);
  const discoveredHandlers: Array<{ fnNode: FunctionNode; snippetSource: string }> = [];
  const seenNodes = new Set<FunctionNode>();

  walkAst(program, (node, walkCtx) => {
    const enclosingClass = findEnclosingClass(walkCtx.ancestors);
    // 1. *.addEventListener('message', handler)
    if (node.type === 'CallExpression') {
      const call = node as CallExpression;
      const isDirectAddEvent =
        call.callee.type === 'Identifier' && call.callee.name === 'addEventListener';
      const isMemberAddEvent =
        call.callee.type === 'MemberExpression' &&
        getMemberPropName(call.callee) === 'addEventListener';

      if (
        (isDirectAddEvent || isMemberAddEvent) &&
        call.arguments[0] &&
        call.arguments[0].type !== 'SpreadElement' &&
        getStringLiteralValue(call.arguments[0]) === 'message' &&
        call.arguments[1] &&
        call.arguments[1].type !== 'SpreadElement'
      ) {
        const receiverExpr = isMemberAddEvent
          ? ((call.callee as { object: Expression }).object)
          : null;
        if (!isWindowPostMessageTarget(receiverExpr, nonWindowReceivers, isWorkerCtx)) {
          return;
        }
        const fn = resolveHandlerExpression(call.arguments[1] as Expression, program, enclosingClass);
        if (fn && !seenNodes.has(fn)) {
          seenNodes.add(fn);
          discoveredHandlers.push({
            fnNode: fn,
            snippetSource: extractCodeSnippet(source, fn, 4000),
          });
        }
      }
    }

    // 2. *.onmessage = handler
    if (node.type === 'AssignmentExpression') {
      const assign = node as AssignmentExpression;
      const isBareOnMessage =
        assign.left.type === 'Identifier' && assign.left.name === 'onmessage';
      const isMemberOnMessage =
        assign.left.type === 'MemberExpression' &&
        getMemberPropName(assign.left) === 'onmessage';

      if (isBareOnMessage || isMemberOnMessage) {
        const receiverExpr = isMemberOnMessage
          ? ((assign.left as { object: Expression }).object)
          : null;
        if (!isWindowPostMessageTarget(receiverExpr, nonWindowReceivers, isWorkerCtx)) {
          return;
        }
        const fn = resolveHandlerExpression(assign.right, program, enclosingClass);
        if (fn && !seenNodes.has(fn)) {
          seenNodes.add(fn);
          discoveredHandlers.push({
            fnNode: fn,
            snippetSource: extractCodeSnippet(source, fn, 4000),
          });
        }
      }
    }
  });

  const listenerResults: ListenerAnalysisResult[] = [];
  const findings: Finding[] = [];
  const seenFindingKeys = new Set<string>();

  const pushUniqueFinding = (f: Finding): void => {
    const key = `${f.ruleId}:${f.evidence.filePath ?? ''}:${f.evidence.line ?? 0}:${f.evidence.codeSnippet}`;
    if (!seenFindingKeys.has(key)) {
      seenFindingKeys.add(key);
      findings.push(f);
    }
  };

  for (const item of discoveredHandlers) {
    const parsed = buildParsedHandlerFromFunction(item.fnNode, program, 0);
    const evaluated = evaluateListenerRules({
      parsed,
      sourceCode: source,
      bundleSource: source,
      bundleAst: program,
      reachability,
      isSandboxed: options.isSandboxed,
      filePath: options.filePath,
    });

    const noise = classifyNoise(item.snippetSource, options.filePath);
    listenerResults.push({
      findings: evaluated.findings,
      sinks: evaluated.sinks,
      schema: evaluated.schema,
      noise,
      ...(reachability ? { reachability } : {}),
      annotations: evaluated.annotations,
      helperResolved: evaluated.helperResolved,
    });

    for (const f of evaluated.findings) {
      pushUniqueFinding(f);
    }
  }

  // Also scan the entire module for standalone postMessage(payload, "*") calls
  const bundleConstants = collectBundleConstants(program);
  const staticOutgoingFindings = runStaticRule006({
    astNode: program,
    sourceCode: source,
    scope: {
      eventVars: new Set(),
      originVars: new Set(),
      dataVars: new Set(),
      sourceVars: new Set(),
      urlOriginVars: new Set(),
      constants: bundleConstants,
      dataPaths: new Map(),
      requiresJsonParse: false,
    },
    reachability,
    filePath: options.filePath,
    lineOffset: 0,
  });

  for (const f of staticOutgoingFindings) {
    pushUniqueFinding(f);
  }

  return {
    listenersAnalyzed: listenerResults.length,
    outgoingAnalyzed: staticOutgoingFindings.length,
    findings,
    listenerResults,
    outgoingResults: staticOutgoingFindings.map((f) => ({ findings: [f] })),
  };
}
