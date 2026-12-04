import type {
  CallExpression,
  Expression,
  Identifier,
  MemberExpression,
  NewExpression,
  Node as EstreeNode,
  Pattern,
  VariableDeclarator,
} from 'estree';
import type { ParsedHandler } from '../types.js';
import { walkAst } from '../parser/js-parser.js';

export interface HandlerScope {
  eventVars: Set<string>;
  originVars: Set<string>;
  dataVars: Set<string>;
  sourceVars: Set<string>;
  urlOriginVars: Set<string>;
  /** Local or module-level constant initializer expressions */
  constants: Map<string, Expression>;
  /** Variable aliases tracing back to a property path on event.data */
  dataPaths: Map<string, string[]>;
  requiresJsonParse: boolean;
}

function getPropertyName(node: MemberExpression): string | undefined {
  if (!node.computed && node.property.type === 'Identifier') {
    return node.property.name;
  }
  if (node.computed && node.property.type === 'Literal' && typeof node.property.value === 'string') {
    return node.property.value;
  }
  return undefined;
}

function unwrapChainOrTs(expr: Expression): Expression {
  let current: Expression = expr;
  while (true) {
    if (current.type === 'ChainExpression') {
      current = current.expression;
      continue;
    }
    const rec = current as unknown as { type: string; expression?: Expression };
    if (
      (rec.type === 'TSAsExpression' ||
        rec.type === 'TSNonNullExpression' ||
        rec.type === 'TSTypeAssertion' ||
        rec.type === 'TSSatisfiesExpression') &&
      rec.expression
    ) {
      current = rec.expression;
      continue;
    }
    break;
  }
  return current;
}

export function getMemberChainPath(expr: Expression, scope: HandlerScope): string[] | undefined {
  const clean = unwrapChainOrTs(expr);
  if (clean.type === 'Identifier') {
    if (scope.dataVars.has(clean.name)) {
      return scope.dataPaths.get(clean.name) ?? [];
    }
    return undefined;
  }
  if (clean.type === 'MemberExpression') {
    const propName = getPropertyName(clean);
    if (!propName) return undefined;
    if (clean.object.type === 'Identifier' && scope.eventVars.has(clean.object.name) && propName === 'data') {
      return [];
    }
    const parentPath = getMemberChainPath(clean.object as Expression, scope);
    if (parentPath !== undefined) {
      return [...parentPath, propName];
    }
  }
  return undefined;
}

export function isOriginExpression(expr: EstreeNode | null | undefined, scope: HandlerScope): boolean {
  if (!expr) return false;
  const clean = unwrapChainOrTs(expr as Expression);
  if (clean.type === 'Identifier') {
    return scope.originVars.has(clean.name);
  }
  if (clean.type === 'CallExpression' && clean.callee.type === 'MemberExpression') {
    const method = getPropertyName(clean.callee);
    if (
      (method === 'toLowerCase' || method === 'toUpperCase' || method === 'trim') &&
      isOriginExpression(clean.callee.object, scope)
    ) {
      return true;
    }
  }
  if (clean.type === 'MemberExpression') {
    const prop = getPropertyName(clean);
    if (prop === 'origin') {
      if (clean.object.type === 'Identifier' && scope.eventVars.has(clean.object.name)) {
        return true;
      }
      if (clean.object.type === 'Identifier' && scope.urlOriginVars.has(clean.object.name)) {
        return true;
      }
      // new URL(e.origin).origin
      if (clean.object.type === 'NewExpression') {
        const ne = clean.object as NewExpression;
        if (
          ne.callee.type === 'Identifier' &&
          ne.callee.name === 'URL' &&
          ne.arguments[0] &&
          isOriginExpression(ne.arguments[0], scope)
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

export function isUrlNormalizedOrigin(expr: EstreeNode | null | undefined, scope: HandlerScope): boolean {
  if (!expr) return false;
  const clean = unwrapChainOrTs(expr as Expression);
  if (clean.type === 'Identifier' && scope.urlOriginVars.has(clean.name)) {
    return true;
  }
  if (clean.type === 'MemberExpression') {
    const prop = getPropertyName(clean);
    if (prop === 'origin') {
      if (clean.object.type === 'Identifier' && scope.urlOriginVars.has(clean.object.name)) {
        return true;
      }
      if (clean.object.type === 'NewExpression') {
        const ne = clean.object as NewExpression;
        if (
          ne.callee.type === 'Identifier' &&
          ne.callee.name === 'URL' &&
          ne.arguments[0] &&
          isOriginExpression(ne.arguments[0], scope)
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

export function isSourceExpression(expr: EstreeNode | null | undefined, scope: HandlerScope): boolean {
  if (!expr) return false;
  const clean = unwrapChainOrTs(expr as Expression);
  if (clean.type === 'Identifier') {
    return scope.sourceVars.has(clean.name);
  }
  if (clean.type === 'MemberExpression') {
    const prop = getPropertyName(clean);
    if (
      prop === 'source' &&
      clean.object.type === 'Identifier' &&
      scope.eventVars.has(clean.object.name)
    ) {
      return true;
    }
  }
  return false;
}

export function isDataExpression(expr: EstreeNode | null | undefined, scope: HandlerScope): boolean {
  if (!expr) return false;
  const clean = unwrapChainOrTs(expr as Expression);
  if (getMemberChainPath(clean, scope) !== undefined) {
    return true;
  }
  if (clean.type === 'BinaryExpression' && clean.operator === '+') {
    return (
      isDataExpression(clean.left as Expression, scope) ||
      isDataExpression(clean.right as Expression, scope)
    );
  }
  if (clean.type === 'TemplateLiteral') {
    return clean.expressions.some((item) => isDataExpression(item, scope));
  }
  if (clean.type === 'LogicalExpression') {
    return isDataExpression(clean.left, scope) || isDataExpression(clean.right, scope);
  }
  if (clean.type === 'ConditionalExpression') {
    return (
      isDataExpression(clean.consequent, scope) || isDataExpression(clean.alternate, scope)
    );
  }
  if (clean.type === 'CallExpression') {
    if (clean.arguments.some((arg) => isDataExpression(arg, scope))) {
      return true;
    }
    if (clean.callee.type === 'MemberExpression') {
      return isDataExpression(clean.callee.object as Expression, scope);
    }
  }
  if (clean.type === 'ObjectExpression') {
    return clean.properties.some(
      (p) => p.type === 'Property' && isDataExpression(p.value, scope)
    );
  }
  if (clean.type === 'ArrayExpression') {
    return clean.elements.some((el) => el !== null && isDataExpression(el, scope));
  }
  return false;
}

export function isJsonParseCall(expr: Expression): CallExpression | undefined {
  const clean = unwrapChainOrTs(expr);
  if (
    clean.type === 'CallExpression' &&
    clean.callee.type === 'MemberExpression' &&
    clean.callee.object.type === 'Identifier' &&
    clean.callee.object.name === 'JSON' &&
    getPropertyName(clean.callee) === 'parse'
  ) {
    return clean;
  }
  return undefined;
}

function extractTargetPatternName(pattern: Pattern): string | undefined {
  if (pattern.type === 'Identifier') return pattern.name;
  if (pattern.type === 'AssignmentPattern' && pattern.left.type === 'Identifier') {
    return pattern.left.name;
  }
  return undefined;
}

export function buildHandlerScope(
  parsed: ParsedHandler,
  extraConstants?: Map<string, Expression>
): HandlerScope {
  const scope: HandlerScope = {
    eventVars: new Set<string>(),
    originVars: new Set<string>(),
    dataVars: new Set<string>(),
    sourceVars: new Set<string>(),
    urlOriginVars: new Set<string>(),
    constants: new Map<string, Expression>(extraConstants),
    dataPaths: new Map<string, string[]>(),
    requiresJsonParse: false,
  };

  if (parsed.eventParamName) {
    scope.eventVars.add(parsed.eventParamName);
  }
  for (const name of parsed.destructuredOriginNames) {
    scope.originVars.add(name);
  }
  for (const name of parsed.destructuredDataNames) {
    scope.dataVars.add(name);
    scope.dataPaths.set(name, []);
  }
  for (const name of parsed.destructuredSourceNames) {
    scope.sourceVars.add(name);
  }

  // Multi-pass alias resolution inside handler body so `const d = e.data; const { html } = d;` resolves cleanly
  for (let pass = 0; pass < 3; pass++) {
    walkAst(parsed.bodyNode, (node) => {
      if (node.type !== 'VariableDeclarator') return;
      const decl = node as VariableDeclarator;
      if (!decl.init) return;
      const init = unwrapChainOrTs(decl.init);

      if (decl.id.type === 'Identifier') {
        const name = decl.id.name;
        scope.constants.set(name, init);

        if (isOriginExpression(init, scope)) {
          scope.originVars.add(name);
        }
        if (isSourceExpression(init, scope)) {
          scope.sourceVars.add(name);
        }
        if (
          init.type === 'NewExpression' &&
          init.callee.type === 'Identifier' &&
          init.callee.name === 'URL' &&
          init.arguments[0] &&
          isOriginExpression(init.arguments[0], scope)
        ) {
          scope.urlOriginVars.add(name);
        }

        const jsonCall = isJsonParseCall(init);
        if (jsonCall && jsonCall.arguments[0] && isDataExpression(jsonCall.arguments[0], scope)) {
          scope.requiresJsonParse = true;
          scope.dataVars.add(name);
          scope.dataPaths.set(name, []);
        } else if (init.type === 'ConditionalExpression') {
          const testJson = isJsonParseCall(init.consequent) ?? isJsonParseCall(init.alternate);
          if (
            (testJson && testJson.arguments[0] && isDataExpression(testJson.arguments[0], scope)) ||
            isDataExpression(init, scope)
          ) {
            if (testJson) scope.requiresJsonParse = true;
            scope.dataVars.add(name);
            scope.dataPaths.set(name, []);
          }
        } else {
          const path = getMemberChainPath(init, scope);
          if (path !== undefined) {
            scope.dataVars.add(name);
            scope.dataPaths.set(name, path);
          } else if (isDataExpression(init, scope)) {
            scope.dataVars.add(name);
            scope.dataPaths.set(name, []);
          }
        }
      } else if (decl.id.type === 'ObjectPattern') {
        // Handle `const { origin, data, source } = e` or `const { html, action } = msg`
        const isEventObj = init.type === 'Identifier' && scope.eventVars.has(init.name);
        const dataPath = getMemberChainPath(init, scope);
        const jsonCall = isJsonParseCall(init);
        const isJsonData = Boolean(
          jsonCall && jsonCall.arguments[0] && isDataExpression(jsonCall.arguments[0], scope)
        );
        if (isJsonData) scope.requiresJsonParse = true;

        for (const prop of decl.id.properties) {
          if (prop.type !== 'Property' || prop.computed) continue;
          const keyName =
            prop.key.type === 'Identifier'
              ? prop.key.name
              : prop.key.type === 'Literal' && typeof prop.key.value === 'string'
                ? prop.key.value
                : undefined;
          const localName = extractTargetPatternName(prop.value);
          if (!keyName || !localName) continue;

          if (isEventObj) {
            if (keyName === 'origin') scope.originVars.add(localName);
            if (keyName === 'data') {
              scope.dataVars.add(localName);
              scope.dataPaths.set(localName, []);
            }
            if (keyName === 'source') scope.sourceVars.add(localName);
          } else if (dataPath !== undefined || isJsonData) {
            scope.dataVars.add(localName);
            scope.dataPaths.set(localName, [...(dataPath ?? []), keyName]);
          }
        }
      }
    });
  }

  return scope;
}

export interface ResolvedRegex {
  pattern: string;
  flags: string;
  node: EstreeNode;
}

/**
 * Resolve a RegExp literal or `new RegExp("...")` expression directly or through local/bundle constants.
 */
export function resolveRegexExpression(
  expr: EstreeNode | null | undefined,
  scope: HandlerScope,
  depth = 0
): ResolvedRegex | undefined {
  if (!expr || depth > 4) return undefined;
  const clean = unwrapChainOrTs(expr as Expression);

  if (clean.type === 'Literal' && 'regex' in clean && clean.regex) {
    return {
      pattern: clean.regex.pattern,
      flags: clean.regex.flags,
      node: clean,
    };
  }

  if (clean.type === 'NewExpression' || clean.type === 'CallExpression') {
    if (clean.callee.type === 'Identifier' && clean.callee.name === 'RegExp') {
      const patArg = clean.arguments[0];
      const flagArg = clean.arguments[1];
      if (patArg && patArg.type === 'Literal' && typeof patArg.value === 'string') {
        const flags =
          flagArg && flagArg.type === 'Literal' && typeof flagArg.value === 'string'
            ? flagArg.value
            : '';
        return {
          pattern: patArg.value,
          flags,
          node: clean,
        };
      }
    }
  }

  if (clean.type === 'Identifier') {
    const bound = scope.constants.get((clean as Identifier).name);
    if (bound) {
      return resolveRegexExpression(bound, scope, depth + 1);
    }
  }

  return undefined;
}

export function resolveConstantExpression(
  expr: Expression,
  scope: HandlerScope,
  depth = 0
): Expression {
  if (depth > 4) return expr;
  const clean = unwrapChainOrTs(expr);
  if (clean.type === 'Identifier') {
    const next = scope.constants.get(clean.name);
    if (next) return resolveConstantExpression(next, scope, depth + 1);
  }
  return clean;
}

export function collectBundleConstants(ast: EstreeNode): Map<string, Expression> {
  const constants = new Map<string, Expression>();
  walkAst(ast, (node, ctx) => {
    if (isFunctionNodeLike(node)) {
      // Only collect top-level / enclosing constants without descending into unrelated function bodies
      if (ctx.ancestors.length > 0) {
        ctx.skip();
      }
      return;
    }
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
      constants.set(node.id.name, unwrapChainOrTs(node.init));
    }
  });
  return constants;
}

function isFunctionNodeLike(node: EstreeNode): boolean {
  return (
    node.type === 'FunctionDeclaration' ||
    node.type === 'FunctionExpression' ||
    node.type === 'ArrowFunctionExpression'
  );
}
