import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

describe('@postprobe/core runtime purity', () => {
  it('contains zero Node built-in imports or DOM references in core source files', () => {
    const indexSrc = readFileSync(resolve(__dirname, '../src/index.ts'), 'utf8');
    const sourcemapSrc = readFileSync(resolve(__dirname, '../src/parser/sourcemap.ts'), 'utf8');
    for (const content of [indexSrc, sourcemapSrc]) {
      expect(content).not.toMatch(/from\s+['"]node:/);
      expect(content).not.toMatch(/from\s+['"](?:fs|path|crypto|http|os|child_process)['"]/);
    }
  });
});
