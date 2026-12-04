import * as acorn from 'acorn';
import type {
  ArrowFunctionExpression,
  AssignmentPattern,
  FunctionDeclaration,
  FunctionExpression,
  Identifier,
  Node as EstreeNode,
  ObjectPattern,
  Pattern,
  Program,
  Property,
} from 'estree';
import type { ParsedHandler } from '../types.js';

export type FunctionNode = FunctionDeclaration | FunctionExpression | ArrowFunctionExpression;

export interface AstWalkContext {
  ancestors: EstreeNode[];
  skip: () => void;
  stop: () => void;
}

export type AstVisitor = (node: EstreeNode, ctx: AstWalkContext) => void;

const CHILD_IGNORE_KEYS = new Set(['type', 'start', 'end', 'loc', 'range', 'raw', 'extra']);

export function isAstNode(value: unknown): value is EstreeNode {
  return (
    typeof value === 'object' &&
    value !== null &&
    'type' in value &&
    typeof (value as { type: unknown }).type === 'string'
  );
}

/**
 * Safely traverse an ESTree AST (compatible with both acorn and normalized Babel ASTs).
 */
export function walkAst(root: EstreeNode | null | undefined, visitor: AstVisitor): void {
  if (!root || !isAstNode(root)) return;

  let stopped = false;
  const ancestors: EstreeNode[] = [];

  function visit(node: EstreeNode): void {
    if (stopped) return;
    let skipped = false;
    const ctx: AstWalkContext = {
      ancestors,
      skip: () => {
        skipped = true;
      },
      stop: () => {
        stopped = true;
      },
    };
    visitor(node, ctx);
    if (stopped || skipped) return;

    ancestors.push(node);
    const record = node as unknown as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (CHILD_IGNORE_KEYS.has(key)) continue;
      const child = record[key];
      if (Array.isArray(child)) {
        for (const item of child) {
          if (stopped) break;
          if (isAstNode(item)) {
            visit(item);
          }
        }
      } else if (isAstNode(child)) {
        visit(child);
      }
    }
    ancestors.pop();
  }

  visit(root);
}

export function isFunctionNode(node: EstreeNode | null | undefined): node is FunctionNode {
  return (
    node !== null &&
    node !== undefined &&
    (node.type === 'FunctionDeclaration' ||
      node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression')
  );
}

/**
 * Parse a complete JS file/bundle into an ESTree Program.
 */
export function parseProgram(source: string): Program {
  try {
    return acorn.parse(source, {
      ecmaVersion: 'latest',
      sourceType: 'module',
      locations: true,
    }) as unknown as Program;
  } catch {
    return acorn.parse(source, {
      ecmaVersion: 'latest',
      sourceType: 'script',
      locations: true,
      allowReturnOutsideFunction: true,
    }) as unknown as Program;
  }
}

function unwrapParamPattern(param: Pattern): Pattern {
  if (param.type === 'AssignmentPattern') {
    return (param as AssignmentPattern).left;
  }
  return param;
}

function extractPropertyKeyName(prop: Property): string | undefined {
  if (prop.computed) return undefined;
  if (prop.key.type === 'Identifier') return prop.key.name;
  if (prop.key.type === 'Literal' && typeof prop.key.value === 'string') return prop.key.value;
  return undefined;
}

function extractTargetIdentifierName(pattern: Pattern): string | undefined {
  const unwrapped = unwrapParamPattern(pattern);
  if (unwrapped.type === 'Identifier') return unwrapped.name;
  return undefined;
}

export function extractHandlerParamBindings(fnNode: FunctionNode): {
  eventParamName?: string;
  destructuredOriginNames: string[];
  destructuredDataNames: string[];
  destructuredSourceNames: string[];
} {
  const destructuredOriginNames: string[] = [];
  const destructuredDataNames: string[] = [];
  const destructuredSourceNames: string[] = [];
  let eventParamName: string | undefined;

  const firstParam = fnNode.params[0];
  if (!firstParam) {
    return {
      eventParamName,
      destructuredOriginNames,
      destructuredDataNames,
      destructuredSourceNames,
    };
  }

  const target = unwrapParamPattern(firstParam);
  if (target.type === 'Identifier') {
    eventParamName = (target as Identifier).name;
  } else if (target.type === 'ObjectPattern') {
    const objPat = target as ObjectPattern;
    for (const prop of objPat.properties) {
      if (prop.type !== 'Property') continue;
      const keyName = extractPropertyKeyName(prop);
      const localName = extractTargetIdentifierName(prop.value);
      if (!keyName || !localName) continue;
      if (keyName === 'origin') destructuredOriginNames.push(localName);
      if (keyName === 'data') destructuredDataNames.push(localName);
      if (keyName === 'source') destructuredSourceNames.push(localName);
    }
  }

  return {
    eventParamName,
    destructuredOriginNames,
    destructuredDataNames,
    destructuredSourceNames,
  };
}

function findPrimaryFunction(program: Program): FunctionNode | undefined {
  for (const stmt of program.body) {
    if (stmt.type === 'FunctionDeclaration') {
      return stmt;
    }
    if (stmt.type === 'ExpressionStatement') {
      const expr = stmt.expression;
      if (isFunctionNode(expr)) return expr;
      if (expr.type === 'ObjectExpression') {
        for (const prop of expr.properties) {
          if (prop.type === 'Property' && isFunctionNode(prop.value)) {
            return prop.value;
          }
        }
      }
      if (expr.type === 'ClassExpression') {
        for (const el of expr.body.body) {
          if (el.type === 'MethodDefinition' && isFunctionNode(el.value)) {
            return el.value;
          }
        }
      }
    }
  }
  return undefined;
}

function createEmptyParsedHandler(
  unparseable: 'native-code' | 'syntax-error',
  errorMessage?: string
): ParsedHandler {
  return {
    ast: { type: 'Program', sourceType: 'script', body: [] },
    functionNode: { type: 'EmptyStatement' },
    bodyNode: { type: 'EmptyStatement' },
    destructuredOriginNames: [],
    destructuredDataNames: [],
    destructuredSourceNames: [],
    lineOffset: 0,
    unparseable,
    errorMessage,
  };
}

/**
 * Parse a runtime `fn.toString()` or function expression/declaration into a normalized ParsedHandler.
 */
export function parseHandlerSource(source: string, lineOffset = 0): ParsedHandler {
  const trimmed = source.trim();
  if (!trimmed) {
    return createEmptyParsedHandler('syntax-error', 'Empty handler source');
  }
  if (trimmed.includes('[native code]')) {
    return createEmptyParsedHandler('native-code', 'Function body is native code');
  }

  const attempts: Array<{ code: string }> = [
    { code: trimmed },
    { code: `(${trimmed})` },
    { code: `({ ${trimmed} })` },
    { code: `(class { ${trimmed} })` },
  ];

  let lastError: string | undefined;

  for (const attempt of attempts) {
    try {
      const ast = acorn.parse(attempt.code, {
        ecmaVersion: 'latest',
        sourceType: 'script',
        locations: true,
        allowReturnOutsideFunction: true,
      }) as unknown as Program;

      const fnNode = findPrimaryFunction(ast);
      if (!fnNode) continue;

      const bindings = extractHandlerParamBindings(fnNode);
      return {
        ast,
        functionNode: fnNode,
        bodyNode: fnNode.body,
        ...bindings,
        lineOffset,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }

  return createEmptyParsedHandler('syntax-error', lastError ?? 'Failed to parse handler');
}

export function buildParsedHandlerFromFunction(
  fnNode: FunctionNode,
  ast: Program,
  lineOffset = 0
): ParsedHandler {
  const bindings = extractHandlerParamBindings(fnNode);
  return {
    ast,
    functionNode: fnNode,
    bodyNode: fnNode.body,
    ...bindings,
    lineOffset,
  };
}

export function getNodeLine(node: EstreeNode | null | undefined, lineOffset = 0): number {
  const rawLine = node?.loc?.start.line ?? 1;
  return rawLine + lineOffset;
}

export function getNodeColumn(node: EstreeNode | null | undefined): number {
  return node?.loc?.start.column ?? 0;
}

export function extractCodeSnippet(source: string, node?: EstreeNode | null, maxLen = 240): string {
  const raw =
    node && typeof (node as unknown as { start?: number }).start === 'number' && typeof (node as unknown as { end?: number }).end === 'number'
      ? source.slice(
          (node as unknown as { start: number }).start,
          (node as unknown as { end: number }).end
        )
      : source;
  const normalized = raw.trim();
  if (normalized.length <= maxLen) return normalized;
  return `${normalized.slice(0, maxLen - 3)}...`;
}
