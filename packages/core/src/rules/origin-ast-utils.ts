import type {
  ArrayExpression,
  BinaryExpression,
  CallExpression,
  Expression,
  IfStatement,
  MemberExpression,
  NewExpression,
  Node as EstreeNode,
  ThrowStatement,
  ReturnStatement,
} from 'estree';
import { walkAst } from '../parser/js-parser.js';
import {
  isOriginExpression,
  isSourceExpression,
  resolveConstantExpression,
  type HandlerScope,
} from '../analysis/scope-tracker.js';

export function getMemberPropName(mem: MemberExpression): string | undefined {
  if (!mem.computed && mem.property.type === 'Identifier') return mem.property.name;
  if (mem.computed && mem.property.type === 'Literal' && typeof mem.property.value === 'string') {
    return mem.property.value;
  }
  return undefined;
}

export function unwrapExpression(expr: Expression): Expression {
  let current = expr;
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

export function getStringLiteralValue(node: EstreeNode | null | undefined): string | undefined {
  if (!node) return undefined;
  const clean = unwrapExpression(node as Expression);
  if (clean.type === 'Literal' && typeof clean.value === 'string') {
    return clean.value;
  }
  return undefined;
}

export function isSelfOriginExpr(expr: Expression): boolean {
  const clean = unwrapExpression(expr);
  if (clean.type !== 'MemberExpression') return false;
  const prop = getMemberPropName(clean);
  if (prop !== 'origin') return false;

  if (clean.object.type === 'Identifier') {
    return (
      clean.object.name === 'window' ||
      clean.object.name === 'location' ||
      clean.object.name === 'self'
    );
  }
  if (clean.object.type === 'MemberExpression') {
    const innerProp = getMemberPropName(clean.object);
    return (
      innerProp === 'location' &&
      clean.object.object.type === 'Identifier' &&
      (clean.object.object.name === 'window' || clean.object.object.name === 'self')
    );
  }
  return false;
}

export function extractArrayElementsFromExpr(
  expr: Expression,
  scope: HandlerScope
): string[] {
  const resolved = resolveConstantExpression(expr, scope);
  let targetArray: ArrayExpression | undefined;

  if (resolved.type === 'ArrayExpression') {
    targetArray = resolved;
  } else if (
    resolved.type === 'NewExpression' &&
    resolved.callee.type === 'Identifier' &&
    resolved.callee.name === 'Set' &&
    resolved.arguments[0]
  ) {
    const argResolved = resolveConstantExpression(resolved.arguments[0] as Expression, scope);
    if (argResolved.type === 'ArrayExpression') {
      targetArray = argResolved;
    }
  }

  if (!targetArray) return [];
  const values: string[] = [];
  for (const el of targetArray.elements) {
    if (!el || el.type === 'SpreadElement') continue;
    const str = getStringLiteralValue(el);
    if (str !== undefined) values.push(str);
  }
  return values;
}

/**
 * Detect SAFE allowlist membership calls where `event.origin` is the ARGUMENT (not receiver):
 *   ALLOWED.includes(e.origin)
 *   ALLOWED_SET.has(e.origin)
 *   ALLOWED.indexOf(e.origin)
 *   new Set([...]).has(e.origin)
 */
export function inspectAllowlistMembershipCall(
  call: CallExpression,
  scope: HandlerScope
): { isAllowlistLookup: boolean; receiverValues: string[]; includesNull: boolean } | undefined {
  if (call.callee.type !== 'MemberExpression') return undefined;
  const method = getMemberPropName(call.callee);
  if (method !== 'includes' && method !== 'has' && method !== 'indexOf') return undefined;

  const firstArg = call.arguments[0];
  if (!firstArg || firstArg.type === 'SpreadElement') return undefined;
  if (!isOriginExpression(firstArg, scope)) return undefined;

  // Guard against e.origin.includes(...) which is NOT an allowlist lookup
  if (isOriginExpression(call.callee.object, scope)) return undefined;

  const receiverValues = extractArrayElementsFromExpr(call.callee.object as Expression, scope);
  return {
    isAllowlistLookup: true,
    receiverValues,
    includesNull: receiverValues.includes('null'),
  };
}

export function blockUnconditionallyTerminates(node: EstreeNode | null | undefined): boolean {
  if (!node) return false;
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') {
    const _r = node as ReturnStatement | ThrowStatement;
    return Boolean(_r);
  }
  if (node.type === 'BlockStatement') {
    for (const stmt of node.body) {
      if (blockUnconditionallyTerminates(stmt)) return true;
    }
    return false;
  }
  if (node.type === 'IfStatement') {
    const ifStmt = node as IfStatement;
    return (
      blockUnconditionallyTerminates(ifStmt.consequent) &&
      blockUnconditionallyTerminates(ifStmt.alternate)
    );
  }
  return false;
}

export function containsExplicitNullRejection(
  bodyNode: EstreeNode,
  scope: HandlerScope
): boolean {
  let found = false;
  walkAst(bodyNode, (node) => {
    if (node.type !== 'IfStatement') return;
    const ifStmt = node as IfStatement;
    if (!blockUnconditionallyTerminates(ifStmt.consequent)) return;

    let testsNullOrigin = false;
    walkAst(ifStmt.test, (testNode) => {
      if (testNode.type !== 'BinaryExpression') return;
      const bin = testNode as BinaryExpression;
      if (bin.operator !== '===' && bin.operator !== '==') return;
      const leftStr = getStringLiteralValue(bin.left);
      const rightStr = getStringLiteralValue(bin.right);
      if (
        (isOriginExpression(bin.left, scope) && rightStr === 'null') ||
        (isOriginExpression(bin.right, scope) && leftStr === 'null')
      ) {
        testsNullOrigin = true;
      }
    });
    if (testsNullOrigin) found = true;
  });
  return found;
}

export function hasAnyOriginOrSourceCheck(
  bodyNode: EstreeNode,
  scope: HandlerScope
): { hasOriginCheck: boolean; hasSourceCheck: boolean } {
  let hasOriginCheck = false;
  let hasSourceCheck = false;

  walkAst(bodyNode, (node) => {
    if (isOriginExpression(node, scope)) {
      hasOriginCheck = true;
    }
    if (isSourceExpression(node, scope)) {
      hasSourceCheck = true;
    }
    if (node.type === 'NewExpression') {
      const ne = node as NewExpression;
      if (
        ne.callee.type === 'Identifier' &&
        ne.callee.name === 'URL' &&
        ne.arguments[0] &&
        isOriginExpression(ne.arguments[0], scope)
      ) {
        hasOriginCheck = true;
      }
    }
  });

  return { hasOriginCheck, hasSourceCheck };
}

export function findAllowedOriginHint(
  bodyNode: EstreeNode,
  scope: HandlerScope
): string | undefined {
  let hint: string | undefined;
  walkAst(bodyNode, (node, ctx) => {
    if (hint) {
      ctx.stop();
      return;
    }
    if (node.type === 'BinaryExpression') {
      const bin = node as BinaryExpression;
      if (isOriginExpression(bin.left, scope)) {
        const val = getStringLiteralValue(bin.right);
        if (val && val !== 'null' && val.startsWith('http')) hint = val;
      } else if (isOriginExpression(bin.right, scope)) {
        const val = getStringLiteralValue(bin.left);
        if (val && val !== 'null' && val.startsWith('http')) hint = val;
      }
    }
    if (node.type === 'CallExpression') {
      const call = node as CallExpression;
      if (call.callee.type === 'MemberExpression' && isOriginExpression(call.callee.object, scope)) {
        const argVal = getStringLiteralValue(call.arguments[0]);
        if (argVal) {
          hint = argVal.startsWith('http') ? argVal : `https://${argVal}`;
        }
      }
      const allowlist = inspectAllowlistMembershipCall(call, scope);
      if (allowlist && allowlist.receiverValues.length > 0) {
        const nonNull = allowlist.receiverValues.find((v) => v !== 'null');
        if (nonNull) hint = nonNull;
      }
    }
  });
  return hint;
}
