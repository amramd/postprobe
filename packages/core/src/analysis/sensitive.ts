import type { Expression, ObjectExpression, Property } from 'estree';

const SENSITIVE_KEYWORDS = [
  'token',
  'jwt',
  'auth',
  'session',
  'secret',
  'apikey',
  'api_key',
  'access_token',
  'id_token',
  'refresh_token',
  'csrf',
  'xsrf',
  'cookie',
  'password',
  'passwd',
  'credential',
  'bearer',
  'privatekey',
  'private_key',
  'email',
];

export function matchSensitiveName(name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const kw of SENSITIVE_KEYWORDS) {
    if (lower.includes(kw)) {
      return kw;
    }
  }
  return undefined;
}

export function looksLikeJwtValue(value: string): boolean {
  if (!value.startsWith('eyJ')) return false;
  const parts = value.split('.');
  return parts.length >= 2 && (parts[0]?.length ?? 0) > 6 && (parts[1]?.length ?? 0) > 4;
}

export function detectSensitiveKeysFromList(keys: string[]): string[] {
  const matched = new Set<string>();
  for (const key of keys) {
    const hit = matchSensitiveName(key);
    if (hit) matched.add(hit);
  }
  return [...matched];
}

export function inspectPayloadExpressionSensitivity(expr: Expression | undefined): {
  isSensitive: boolean;
  matchedPatterns: string[];
  keys: string[];
} {
  const matched = new Set<string>();
  const keys: string[] = [];

  function walkExpr(node: Expression | undefined, depth = 0): void {
    if (!node || depth > 5) return;
    if (node.type === 'Identifier') {
      const hit = matchSensitiveName(node.name);
      if (hit) matched.add(hit);
      return;
    }
    if (node.type === 'Literal' && typeof node.value === 'string') {
      if (looksLikeJwtValue(node.value)) {
        matched.add('jwt-value');
      } else {
        const hit = matchSensitiveName(node.value);
        if (hit) matched.add(hit);
      }
      return;
    }
    if (node.type === 'MemberExpression') {
      if (node.property.type === 'Identifier') {
        const hit = matchSensitiveName(node.property.name);
        if (hit) matched.add(hit);
      }
      walkExpr(node.object as Expression, depth + 1);
      return;
    }
    if (node.type === 'ObjectExpression') {
      const obj = node as ObjectExpression;
      for (const prop of obj.properties) {
        if (prop.type === 'Property') {
          const p = prop as Property;
          const keyName =
            p.key.type === 'Identifier'
              ? p.key.name
              : p.key.type === 'Literal' && typeof p.key.value === 'string'
                ? p.key.value
                : undefined;
          if (keyName) {
            keys.push(keyName);
            const hit = matchSensitiveName(keyName);
            if (hit) matched.add(hit);
          }
          walkExpr(p.value as Expression, depth + 1);
        } else if (prop.type === 'SpreadElement') {
          walkExpr(prop.argument, depth + 1);
        }
      }
      return;
    }
    if (node.type === 'ArrayExpression') {
      for (const el of node.elements) {
        if (el && el.type !== 'SpreadElement') walkExpr(el, depth + 1);
      }
      return;
    }
    if (node.type === 'TemplateLiteral') {
      for (const sub of node.expressions) walkExpr(sub, depth + 1);
      return;
    }
    if (node.type === 'CallExpression') {
      if (node.callee.type === 'MemberExpression') {
        walkExpr(node.callee.object as Expression, depth + 1);
        if (node.callee.property.type === 'Identifier') {
          const hit = matchSensitiveName(node.callee.property.name);
          if (hit) matched.add(hit);
        }
      }
      for (const arg of node.arguments) {
        if (arg.type !== 'SpreadElement') walkExpr(arg, depth + 1);
      }
    }
  }

  walkExpr(expr);
  return {
    isSensitive: matched.size > 0,
    matchedPatterns: [...matched],
    keys,
  };
}
