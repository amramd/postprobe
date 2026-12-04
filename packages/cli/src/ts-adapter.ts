import { parse as babelParse } from '@babel/parser';
import {
  analyzeBundle,
  type BundleAnalysisResult,
  type RawHttpHeaders,
} from '@postprobe/core';

type EstreeProgram = NonNullable<NonNullable<Parameters<typeof analyzeBundle>[1]>['bundleAst']>;

type RawBabelNode = Record<string, unknown>;

const TS_WRAPPER_TYPES = new Set([
  'TSAsExpression',
  'TSNonNullExpression',
  'TSTypeAssertion',
  'TSSatisfiesExpression',
  'TypeCastExpression',
]);

const SKIP_STATEMENT_TYPES = new Set([
  'TSInterfaceDeclaration',
  'TSTypeAliasDeclaration',
  'TSEnumDeclaration',
  'TSDeclareFunction',
  'TSModuleDeclaration',
]);

function isRawNode(v: unknown): v is RawBabelNode {
  return typeof v === 'object' && v !== null && 'type' in v && typeof (v as RawBabelNode).type === 'string';
}

/**
 * Recursively normalize a @babel/parser AST (TS/TSX/JSX/JS) into clean ESTree nodes
 * consumable by @postprobe/core's AST analyzer.
 */
export function normalizeBabelAstToEstree(input: unknown): unknown {
  if (Array.isArray(input)) {
    const out: unknown[] = [];
    for (const item of input) {
      if (isRawNode(item) && SKIP_STATEMENT_TYPES.has(item.type as string)) {
        continue;
      }
      const norm = normalizeBabelAstToEstree(item);
      if (norm !== undefined) out.push(norm);
    }
    return out;
  }

  if (!isRawNode(input)) {
    return input;
  }

  const nodeType = input.type as string;

  if (nodeType === 'File') {
    return normalizeBabelAstToEstree(input.program);
  }

  if (TS_WRAPPER_TYPES.has(nodeType) && input.expression) {
    return normalizeBabelAstToEstree(input.expression);
  }

  if (nodeType === 'ExportNamedDeclaration' || nodeType === 'ExportDefaultDeclaration') {
    if (isRawNode(input.declaration) && SKIP_STATEMENT_TYPES.has(input.declaration.type as string)) {
      return { type: 'EmptyStatement', loc: input.loc };
    }
  }

  if (nodeType === 'StringLiteral' || nodeType === 'NumericLiteral' || nodeType === 'BooleanLiteral') {
    return {
      type: 'Literal',
      value: input.value,
      raw: (input.extra as { raw?: string } | undefined)?.raw ?? JSON.stringify(input.value),
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'NullLiteral') {
    return {
      type: 'Literal',
      value: null,
      raw: 'null',
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'RegExpLiteral') {
    return {
      type: 'Literal',
      value: null,
      regex: {
        pattern: input.pattern,
        flags: input.flags ?? '',
      },
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'ObjectProperty') {
    return {
      type: 'Property',
      kind: 'init',
      method: false,
      shorthand: Boolean(input.shorthand),
      computed: Boolean(input.computed),
      key: normalizeBabelAstToEstree(input.key),
      value: normalizeBabelAstToEstree(input.value),
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'ObjectMethod') {
    return {
      type: 'Property',
      kind: input.kind === 'get' || input.kind === 'set' ? input.kind : 'init',
      method: input.kind === 'method',
      shorthand: false,
      computed: Boolean(input.computed),
      key: normalizeBabelAstToEstree(input.key),
      value: {
        type: 'FunctionExpression',
        id: null,
        params: normalizeBabelAstToEstree(input.params),
        body: normalizeBabelAstToEstree(input.body),
        async: Boolean(input.async),
        generator: Boolean(input.generator),
        start: input.start,
        end: input.end,
        loc: input.loc,
      },
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'ClassMethod') {
    return {
      type: 'MethodDefinition',
      kind: input.kind === 'constructor' || input.kind === 'get' || input.kind === 'set' ? input.kind : 'method',
      static: Boolean(input.static),
      computed: Boolean(input.computed),
      key: normalizeBabelAstToEstree(input.key),
      value: {
        type: 'FunctionExpression',
        id: null,
        params: normalizeBabelAstToEstree(input.params),
        body: normalizeBabelAstToEstree(input.body),
        async: Boolean(input.async),
        generator: Boolean(input.generator),
        start: input.start,
        end: input.end,
        loc: input.loc,
      },
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'ClassProperty' || nodeType === 'PropertyDefinition') {
    return {
      type: 'PropertyDefinition',
      computed: Boolean(input.computed),
      static: Boolean(input.static),
      key: normalizeBabelAstToEstree(input.key),
      value: input.value ? normalizeBabelAstToEstree(input.value) : null,
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'OptionalMemberExpression') {
    return {
      type: 'MemberExpression',
      object: normalizeBabelAstToEstree(input.object),
      property: normalizeBabelAstToEstree(input.property),
      computed: Boolean(input.computed),
      optional: Boolean(input.optional),
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  if (nodeType === 'OptionalCallExpression') {
    return {
      type: 'CallExpression',
      callee: normalizeBabelAstToEstree(input.callee),
      arguments: normalizeBabelAstToEstree(input.arguments),
      optional: Boolean(input.optional),
      start: input.start,
      end: input.end,
      loc: input.loc,
    };
  }

  const out: RawBabelNode = {};
  for (const [k, v] of Object.entries(input)) {
    if (
      k === 'typeAnnotation' ||
      k === 'typeParameters' ||
      k === 'returnType' ||
      k === 'leadingComments' ||
      k === 'trailingComments' ||
      k === 'innerComments' ||
      k === 'extra' ||
      k === 'errors'
    ) {
      continue;
    }
    out[k] = normalizeBabelAstToEstree(v);
  }
  return out;
}

export function parseSourceWithBabel(source: string, filePath: string): EstreeProgram {
  const isTs = filePath.endsWith('.ts') || filePath.endsWith('.tsx') || filePath.endsWith('.mts') || filePath.endsWith('.cts');
  const isJsx = filePath.endsWith('.tsx') || filePath.endsWith('.jsx') || filePath.endsWith('.js');

  const plugins: Array<'typescript' | 'jsx' | 'decorators-legacy'> = ['decorators-legacy'];
  if (isTs) plugins.push('typescript');
  if (isJsx) plugins.push('jsx');

  const parsed = babelParse(source, {
    sourceType: 'unambiguous',
    plugins,
    errorRecovery: true,
  });

  return normalizeBabelAstToEstree(parsed) as EstreeProgram;
}

/**
 * Scan a JS/TS/JSX/TSX file using @babel/parser -> ESTree -> @postprobe/core.
 */
export function scanFileSource(
  source: string,
  filePath: string,
  headers?: RawHttpHeaders
): BundleAnalysisResult {
  const estreeProgram = parseSourceWithBabel(source, filePath);
  return analyzeBundle(source, {
    bundleAst: estreeProgram,
    filePath,
    headers,
  });
}
