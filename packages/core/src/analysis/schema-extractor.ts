import type {
  BinaryExpression,
  Expression,
  IfStatement,
  MemberExpression,
  Node as EstreeNode,
  SwitchStatement,
  UnaryExpression,
} from 'estree';
import type { ExtractedMessageSchema, SchemaProperty } from '../types.js';
import { walkAst } from '../parser/js-parser.js';
import { getMemberChainPath, type HandlerScope } from './scope-tracker.js';

interface MutableSchemaNode {
  type: Set<string>;
  enumValues: Set<string>;
  children: Map<string, MutableSchemaNode>;
}

function ensureNode(map: Map<string, MutableSchemaNode>, key: string): MutableSchemaNode {
  let entry = map.get(key);
  if (!entry) {
    entry = { type: new Set<string>(), enumValues: new Set<string>(), children: new Map() };
    map.set(key, entry);
  }
  return entry;
}

function recordPath(
  root: Map<string, MutableSchemaNode>,
  path: string[],
  inferredType?: string,
  enumValue?: string
): void {
  if (path.length === 0) return;
  let currentMap = root;
  let currentNode: MutableSchemaNode | undefined;
  for (const segment of path) {
    currentNode = ensureNode(currentMap, segment);
    currentMap = currentNode.children;
  }
  if (currentNode) {
    if (inferredType) currentNode.type.add(inferredType);
    if (enumValue !== undefined) currentNode.enumValues.add(enumValue);
  }
}

function getStringLiteral(expr: EstreeNode | null | undefined): string | undefined {
  if (expr && expr.type === 'Literal' && typeof expr.value === 'string') {
    return expr.value;
  }
  return undefined;
}

function buildFinalSchema(
  map: Map<string, MutableSchemaNode>,
  requiresJsonParse: boolean,
  branches: string[],
  interfaceName = 'PostMessagePayload'
): ExtractedMessageSchema {
  const properties: Record<string, SchemaProperty> = {};

  for (const [key, node] of map.entries()) {
    const hasChildren = node.children.size > 0;
    const enumArr = [...node.enumValues];
    let resolvedType = 'unknown';

    if (hasChildren) {
      resolvedType = 'object';
    } else if (enumArr.length > 0) {
      resolvedType = 'string';
    } else if (node.type.size > 0) {
      resolvedType = [...node.type].join(' | ');
    }

    const prop: SchemaProperty = {
      type: resolvedType,
      ...(enumArr.length > 0 ? { enumValues: enumArr } : {}),
    };

    if (hasChildren) {
      prop.nested = buildFinalSchema(node.children, false, [], `${key}Payload`);
    }
    properties[key] = prop;
  }

  const typescriptInterface = formatTsInterface(properties, interfaceName);
  return {
    properties,
    requiresJsonParse,
    branches,
    typescriptInterface,
  };
}

function toTsType(prop: SchemaProperty, indent = '  '): string {
  if (prop.enumValues && prop.enumValues.length > 0) {
    return prop.enumValues.map((v) => JSON.stringify(v)).join(' | ');
  }
  if (prop.nested && Object.keys(prop.nested.properties).length > 0) {
    const inner = Object.entries(prop.nested.properties)
      .map(([k, v]) => `${indent}  ${formatKey(k)}?: ${toTsType(v, `${indent}  `)};`)
      .join('\n');
    return `{\n${inner}\n${indent}}`;
  }
  return prop.type === 'unknown' ? 'unknown' : prop.type;
}

function formatKey(key: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key);
}

function formatTsInterface(
  properties: Record<string, SchemaProperty>,
  interfaceName: string
): string {
  const entries = Object.entries(properties);
  if (entries.length === 0) {
    return `export interface ${interfaceName} {\n  [key: string]: unknown;\n}`;
  }
  const lines = entries.map(
    ([key, prop]) => `  ${formatKey(key)}?: ${toTsType(prop, '  ')};`
  );
  return `export interface ${interfaceName} {\n${lines.join('\n')}\n}`;
}

/**
 * Reconstruct the accepted message payload schema and TypeScript interface from AST accesses.
 */
export function extractMessageSchema(
  bodyNode: EstreeNode,
  scope: HandlerScope
): ExtractedMessageSchema {
  const root = new Map<string, MutableSchemaNode>();
  const branches = new Set<string>();

  for (const [, path] of scope.dataPaths.entries()) {
    if (path.length > 0) {
      recordPath(root, path);
    }
  }

  walkAst(bodyNode, (node) => {
    if (node.type === 'MemberExpression') {
      const path = getMemberChainPath(node as MemberExpression, scope);
      if (path && path.length > 0) {
        recordPath(root, path);
      }
    }

    // Detect `typeof msg.height === 'number'`
    if (node.type === 'BinaryExpression') {
      const bin = node as BinaryExpression;
      const isEq = bin.operator === '===' || bin.operator === '==' || bin.operator === '!==' || bin.operator === '!=';
      if (isEq) {
        const leftUnary = bin.left.type === 'UnaryExpression' ? (bin.left as UnaryExpression) : undefined;
        const rightUnary = bin.right.type === 'UnaryExpression' ? (bin.right as UnaryExpression) : undefined;
        if (leftUnary?.operator === 'typeof') {
          const path = getMemberChainPath(leftUnary.argument as Expression, scope);
          const typeLit = getStringLiteral(bin.right);
          if (path && path.length > 0 && typeLit) {
            recordPath(root, path, typeLit);
          }
        } else if (rightUnary?.operator === 'typeof') {
          const path = getMemberChainPath(rightUnary.argument as Expression, scope);
          const typeLit = getStringLiteral(bin.left);
          if (path && path.length > 0 && typeLit) {
            recordPath(root, path, typeLit);
          }
        } else {
          // Detect `if (msg.type === 'resize')`
          const leftPath = getMemberChainPath(bin.left as Expression, scope);
          const rightStr = getStringLiteral(bin.right);
          if (leftPath && leftPath.length > 0 && rightStr !== undefined) {
            recordPath(root, leftPath, 'string', rightStr);
            branches.add(`${leftPath.join('.')} === ${JSON.stringify(rightStr)}`);
          } else {
            const rightPath = getMemberChainPath(bin.right as Expression, scope);
            const leftStr = getStringLiteral(bin.left);
            if (rightPath && rightPath.length > 0 && leftStr !== undefined) {
              recordPath(root, rightPath, 'string', leftStr);
              branches.add(`${rightPath.join('.')} === ${JSON.stringify(leftStr)}`);
            }
          }
        }
      }
    }

    // Detect `switch (msg.type) { case 'foo': ... }`
    if (node.type === 'SwitchStatement') {
      const sw = node as SwitchStatement;
      const path = getMemberChainPath(sw.discriminant, scope);
      if (path && path.length > 0) {
        for (const c of sw.cases) {
          const val = getStringLiteral(c.test);
          if (val !== undefined) {
            recordPath(root, path, 'string', val);
            branches.add(`${path.join('.')} === ${JSON.stringify(val)}`);
          }
        }
      }
    }

    // Detect `if (msg.html)` truthy checks
    if (node.type === 'IfStatement') {
      const ifStmt = node as IfStatement;
      const path = getMemberChainPath(ifStmt.test, scope);
      if (path && path.length > 0) {
        recordPath(root, path);
      }
    }
  });

  return buildFinalSchema(root, scope.requiresJsonParse, [...branches]);
}
