declare module 'regexp-tree' {
  export interface RegExpAstNode {
    type: string;
    body?: RegExpAstNode;
    flags?: string;
    kind?: string;
    value?: string;
    symbol?: string;
    escaped?: boolean;
    capturing?: boolean;
    negative?: boolean;
    expressions?: RegExpAstNode[];
    expression?: RegExpAstNode;
    left?: RegExpAstNode;
    right?: RegExpAstNode;
    quantifier?: RegExpAstNode;
    from?: RegExpAstNode;
    to?: RegExpAstNode;
  }

  const regexpTree: {
    parse(regexp: string, options?: Record<string, unknown>): RegExpAstNode;
    traverse(
      ast: RegExpAstNode,
      handlers: Record<string, ((path: { node: RegExpAstNode }) => void) | unknown>
    ): void;
    generate(ast: RegExpAstNode): string;
  };

  export default regexpTree;
}
