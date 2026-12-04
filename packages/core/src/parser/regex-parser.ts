import regexpTree, { type RegExpAstNode } from 'regexp-tree';
import type { RegexDefect, RegexInspectionResult } from '../types.js';

function escapeForwardSlashes(pattern: string): string {
  let out = '';
  let escaped = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (escaped) {
      out += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      out += ch;
      escaped = true;
      continue;
    }
    if (ch === '/') {
      out += '\\/';
    } else {
      out += ch;
    }
  }
  return out;
}

function collectTopAlternatives(node: RegExpAstNode | undefined): RegExpAstNode[] {
  if (!node) return [];
  if (node.type === 'Disjunction') {
    return [...collectTopAlternatives(node.left), ...collectTopAlternatives(node.right)];
  }
  return [node];
}

function branchStartsWithCaret(node: RegExpAstNode | undefined): boolean {
  if (!node) return false;
  if (node.type === 'Assertion' && node.kind === '^') return true;
  if (node.type === 'Alternative') {
    const exprs = node.expressions ?? [];
    if (exprs.length === 0) return false;
    return branchStartsWithCaret(exprs[0]);
  }
  if (node.type === 'Group' && node.expression) {
    const alts = collectTopAlternatives(node.expression);
    return alts.length > 0 && alts.every((alt) => branchStartsWithCaret(alt));
  }
  return false;
}

function branchEndsWithDollar(node: RegExpAstNode | undefined): boolean {
  if (!node) return false;
  if (node.type === 'Assertion' && node.kind === '$') return true;
  if (node.type === 'Alternative') {
    const exprs = node.expressions ?? [];
    if (exprs.length === 0) return false;
    return branchEndsWithDollar(exprs[exprs.length - 1]);
  }
  if (node.type === 'Group' && node.expression) {
    const alts = collectTopAlternatives(node.expression);
    return alts.length > 0 && alts.every((alt) => branchEndsWithDollar(alt));
  }
  return false;
}

function extractReadableHostHint(node: RegExpAstNode | undefined): string {
  const chars: string[] = [];
  function walk(n: RegExpAstNode | undefined): void {
    if (!n) return;
    if (n.type === 'Char' && n.value) {
      if (n.kind === 'meta' && n.value === '.') {
        chars.push('.');
      } else if (n.value !== '^' && n.value !== '$') {
        chars.push(n.value);
      }
      return;
    }
    if (n.type === 'Alternative' && n.expressions) {
      for (const child of n.expressions) walk(child);
      return;
    }
    if (n.type === 'Disjunction') {
      walk(n.left);
      return;
    }
    if (n.type === 'Group' && n.expression) {
      walk(n.expression);
    }
  }
  walk(node);
  const raw = chars.join('');
  const schemeIdx = raw.indexOf('://');
  const host = schemeIdx !== -1 ? raw.slice(schemeIdx + 3) : raw;
  return host || 'trusted.example';
}

function isDotWildcardRepetition(node: RegExpAstNode | undefined): boolean {
  if (!node || node.type !== 'Repetition') return false;
  const inner = node.expression;
  return Boolean(inner && inner.type === 'Char' && inner.kind === 'meta' && inner.value === '.');
}

function inspectWildcardAndDots(
  node: RegExpAstNode | undefined,
  inCharClass: boolean,
  state: { hasUnescapedDot: boolean; hasWildcardPrefixOrSuffix: boolean }
): void {
  if (!node) return;
  if (node.type === 'CharacterClass') {
    for (const child of node.expressions ?? []) {
      inspectWildcardAndDots(child, true, state);
    }
    return;
  }
  if (node.type === 'Repetition') {
    if (isDotWildcardRepetition(node)) {
      state.hasWildcardPrefixOrSuffix = true;
      return;
    }
    inspectWildcardAndDots(node.expression, inCharClass, state);
    return;
  }
  if (node.type === 'Char' && !inCharClass && node.kind === 'meta' && node.value === '.') {
    state.hasUnescapedDot = true;
    return;
  }
  if (node.type === 'Alternative' && node.expressions) {
    for (const child of node.expressions) {
      inspectWildcardAndDots(child, inCharClass, state);
    }
    return;
  }
  if (node.type === 'Disjunction') {
    inspectWildcardAndDots(node.left, inCharClass, state);
    inspectWildcardAndDots(node.right, inCharClass, state);
    return;
  }
  if (node.type === 'Group' && node.expression) {
    inspectWildcardAndDots(node.expression, inCharClass, state);
  }
}

/**
 * Inspect a RegExp pattern and flags using regexp-tree's true RegExp AST.
 */
export function inspectOriginRegex(pattern: string, flags = ''): RegexInspectionResult {
  const defects: RegexDefect[] = [];
  const escapedPattern = escapeForwardSlashes(pattern);
  const serialized = `/${escapedPattern}/${flags}`;

  let ast: RegExpAstNode;
  try {
    ast = regexpTree.parse(serialized);
  } catch (err) {
    defects.push({
      kind: 'parse-error',
      message: `Unable to parse RegExp AST: ${err instanceof Error ? err.message : String(err)}`,
      bypassExample: 'https://untrusted.example',
    });
    return { pattern, flags, isSafe: false, defects };
  }

  const body = ast.body;
  const alternatives = collectTopAlternatives(body);
  const hostHint = extractReadableHostHint(alternatives[0]);
  const cleanHost = hostHint.startsWith('http') ? hostHint : `https://${hostHint}`;

  if (alternatives.length > 1) {
    const startStates = alternatives.map((alt) => branchStartsWithCaret(alt));
    const endStates = alternatives.map((alt) => branchEndsWithDollar(alt));
    const allStart = startStates.every(Boolean);
    const allEnd = endStates.every(Boolean);
    const anyStart = startStates.some(Boolean);
    const anyEnd = endStates.some(Boolean);

    if ((!allStart || !allEnd) && (anyStart || anyEnd)) {
      const firstUnanchoredEnd = alternatives.find((alt) => !branchEndsWithDollar(alt));
      const firstUnanchoredStart = alternatives.find((alt) => !branchStartsWithCaret(alt));
      const sampleHost = extractReadableHostHint(firstUnanchoredEnd ?? firstUnanchoredStart);
      const bypass = !allEnd
        ? `https://${sampleHost}.untrusted.test`
        : `https://untrusted.test/?https://${sampleHost}`;
      defects.push({
        kind: 'alternation-precedence',
        message:
          'Top-level alternation `|` binds `^` only to the leftmost branch and `$` only to the rightmost branch. Wrap alternatives in a group `(a|b)`.',
        bypassExample: bypass,
      });
    } else {
      if (!allStart) {
        defects.push({
          kind: 'missing-start-anchor',
          message: 'RegExp origin guard is missing a start anchor (`^`).',
          bypassExample: `https://untrusted.test/?${cleanHost}`,
        });
      }
      if (!allEnd) {
        defects.push({
          kind: 'missing-end-anchor',
          message: 'RegExp origin guard is missing an end anchor (`$`).',
          bypassExample: `${cleanHost}.untrusted.test`,
        });
      }
    }
  } else if (alternatives.length === 1) {
    const only = alternatives[0];
    if (!branchStartsWithCaret(only)) {
      defects.push({
        kind: 'missing-start-anchor',
        message: 'RegExp origin guard is missing a start anchor (`^`).',
        bypassExample: `https://untrusted.test/?${cleanHost}`,
      });
    }
    if (!branchEndsWithDollar(only)) {
      defects.push({
        kind: 'missing-end-anchor',
        message: 'RegExp origin guard is missing an end anchor (`$`).',
        bypassExample: `${cleanHost}.untrusted.test`,
      });
    }
  }

  const dotState = { hasUnescapedDot: false, hasWildcardPrefixOrSuffix: false };
  inspectWildcardAndDots(body, false, dotState);

  if (dotState.hasUnescapedDot) {
    const mutatedHost = hostHint.includes('.')
      ? hostHint.replaceAll('.', 'X')
      : `${hostHint}Xcom`;
    defects.push({
      kind: 'unescaped-dot',
      message:
        'Unescaped `.` metacharacter in RegExp origin guard matches any character instead of a literal dot.',
      bypassExample: `https://${mutatedHost}`,
    });
  }

  if (dotState.hasWildcardPrefixOrSuffix) {
    defects.push({
      kind: 'wildcard-suffix-prefix',
      message: 'RegExp origin guard uses an unrestricted `.*` or `.+` wildcard.',
      bypassExample: `${cleanHost}.untrusted.test`,
    });
  }

  return {
    pattern,
    flags,
    isSafe: defects.length === 0,
    defects,
  };
}
