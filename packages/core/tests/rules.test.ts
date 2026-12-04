import { describe, expect, it } from 'vitest';
import {
  analyzeListener,
  analyzeOutgoing,
  inspectOriginRegex,
  parseHandlerSource,
} from '../src/index.js';
import { SAFE_BASELINES, VULNERABLE_FIXTURES } from './fixtures/vulnerable-and-safe.js';

describe('Parser & Normalization', () => {
  it('handles native code gracefully without throwing', () => {
    const parsed = parseHandlerSource('function () { [native code] }');
    expect(parsed.unparseable).toBe('native-code');
    const res = analyzeListener('function () { [native code] }');
    expect(res.unparseable).toBe('native-code');
    expect(res.findings).toHaveLength(0);
  });

  it('handles empty or invalid syntax gracefully without crashing', () => {
    expect(parseHandlerSource('').unparseable).toBe('syntax-error');
    expect(parseHandlerSource('function broken( {').unparseable).toBe('syntax-error');
  });

  it('parses anonymous function expressions', () => {
    expect(parseHandlerSource(VULNERABLE_FIXTURES.pp001DomXss).unparseable).toBeUndefined();
  });

  it('parses minified arrow functions without parentheses or braces', () => {
    expect(parseHandlerSource(VULNERABLE_FIXTURES.pp001MinifiedArrow).unparseable).toBeUndefined();
  });

  it('parses class/object method shorthands', () => {
    expect(parseHandlerSource(VULNERABLE_FIXTURES.pp001MethodShorthand).unparseable).toBeUndefined();
  });

  it('parses async arrow handlers', () => {
    expect(parseHandlerSource(VULNERABLE_FIXTURES.pp001StateActionFetch).unparseable).toBeUndefined();
  });

  it('extracts aliased destructured parameters ({ origin: o, data: d })', () => {
    const destructured = parseHandlerSource('({ origin: o, data: d, source: s }) => { console.log(o, d, s); }');
    expect(destructured.destructuredOriginNames).toEqual(['o']);
    expect(destructured.destructuredDataNames).toEqual(['d']);
    expect(destructured.destructuredSourceNames).toEqual(['s']);
  });
});

describe('PP-001 through PP-007 True Positives', () => {
  it.each([
    ['pp001DomXss', VULNERABLE_FIXTURES.pp001DomXss],
    ['pp001EvalJsonParse', VULNERABLE_FIXTURES.pp001EvalJsonParse],
    ['pp001DestructuredParam', VULNERABLE_FIXTURES.pp001DestructuredParam],
    ['pp001MethodShorthand', VULNERABLE_FIXTURES.pp001MethodShorthand],
    ['pp001MinifiedArrow', VULNERABLE_FIXTURES.pp001MinifiedArrow],
    ['pp001StateActionFetch', VULNERABLE_FIXTURES.pp001StateActionFetch],
  ])('PP-001 detects missing origin validation (%s)', (_label, src) => {
    const res = analyzeListener(src);
    expect(res.findings.map((f) => f.ruleId)).toContain('PP-001');
  });

  it('PP-001 scales severity from critical to high when COOP + frame-ancestors none lock down page', () => {
    const openRes = analyzeListener(VULNERABLE_FIXTURES.pp001DomXss);
    expect(openRes.findings[0]?.severity).toBe('critical');

    const lockedRes = analyzeListener(VULNERABLE_FIXTURES.pp001DomXss, {
      headers: {
        contentSecurityPolicy: "frame-ancestors 'none'",
        crossOriginOpenerPolicy: 'same-origin',
      },
    });
    expect(lockedRes.findings[0]?.severity).toBe('high');
    expect(lockedRes.reachability?.riskMultiplier).toBe('low');
  });

  it.each([
    ['startsWith', VULNERABLE_FIXTURES.pp002StartsWith],
    ['endsWith', VULNERABLE_FIXTURES.pp002EndsWith],
    ['includes', VULNERABLE_FIXTURES.pp002Includes],
    ['indexOf', VULNERABLE_FIXTURES.pp002IndexOf],
  ])('PP-002 detects weak %s check with bypass counterexample', (_method, src) => {
    const res = analyzeListener(src);
    const f = res.findings.find((item) => item.ruleId === 'PP-002');
    expect(f).toBeDefined();
    expect(f?.evidence.bypassExample).toBeTruthy();
  });

  it.each([
    ['missingAnchors', VULNERABLE_FIXTURES.pp003MissingAnchors],
    ['unescapedDot', VULNERABLE_FIXTURES.pp003UnescapedDot],
    ['alternationPrecedence', VULNERABLE_FIXTURES.pp003AlternationPrecedence],
    ['dynamicNewRegExp', VULNERABLE_FIXTURES.pp003DynamicNewRegExp],
    ['implicitSearchRegex', VULNERABLE_FIXTURES.pp003ImplicitSearchRegex],
    ['wildcardSuffix', VULNERABLE_FIXTURES.pp003WildcardSuffix],
  ])('PP-003 detects flawed RegExp origin guard (%s)', (_label, src) => {
    const res = analyzeListener(src);
    expect(res.findings.some((f) => f.ruleId === 'PP-003')).toBe(true);
  });

  it('PP-002 handles toLowerCase() origin aliases, negated indexOf === -1, and bitwise ~indexOf', () => {
    const lowerAlias = `(e) => {
      const origin = e.origin.toLowerCase().trim();
      if (!origin.startsWith('https://trusted.example')) return;
      document.body.innerHTML = e.data.html;
    }`;
    const negatedIdx = `(e) => {
      if (e.origin.indexOf('trusted.example') === -1) return;
      eval(e.data.cmd);
    }`;
    const tildeIdx = `(e) => {
      if (~e.origin.indexOf('trusted.example')) {
        eval(e.data.cmd);
      }
    }`;
    for (const src of [lowerAlias, negatedIdx, tildeIdx]) {
      expect(analyzeListener(src).findings.map((f) => f.ruleId)).toContain('PP-002');
    }
  });

  it('PP-003 AST inspector detects alternation precedence vs safe grouped alternation', () => {
    const alt = inspectOriginRegex('^https:\\/\\/a\\.local|https:\\/\\/b\\.local$');
    expect(alt.isSafe).toBe(false);
    expect(alt.defects[0]?.kind).toBe('alternation-precedence');

    const safeAlt = inspectOriginRegex('^https:\\/\\/(a|b)\\.trusted\\.local$');
    expect(safeAlt.isSafe).toBe(true);
  });

  it.each([
    ['explicitNullTrust', VULNERABLE_FIXTURES.pp004ExplicitNullTrust],
    ['allowlistIncludesNull', VULNERABLE_FIXTURES.pp004AllowlistIncludesNull],
    ['windowOriginWithoutNullGuard', VULNERABLE_FIXTURES.pp004WindowOriginWithoutNullGuard],
  ])('PP-004 detects null/opaque origin pitfall (%s)', (_label, src) => {
    const res = analyzeListener(src);
    expect(res.findings.map((f) => f.ruleId)).toContain('PP-004');
  });

  it.each([
    ['missingReturn', VULNERABLE_FIXTURES.pp005MissingReturn],
    ['unguardedElse', VULNERABLE_FIXTURES.pp005UnguardedElse],
    ['switchPartialGuard', VULNERABLE_FIXTURES.pp005SwitchPartialGuard],
  ])('PP-005 detects control-flow bypass (%s)', (_label, src) => {
    const res = analyzeListener(src);
    expect(res.findings.map((f) => f.ruleId)).toContain('PP-005');
  });

  it('PP-006 detects static wildcard "*" outgoing postMessage with sensitive payload', () => {
    expect(
      analyzeListener(VULNERABLE_FIXTURES.pp006StaticSensitiveWildcard).findings.map((f) => f.ruleId)
    ).toContain('PP-006');
  });

  it('PP-006 detects runtime wildcard "*" outgoing postMessage with sensitive payload', () => {
    const runtimeSensitive = analyzeOutgoing({
      id: 'out-1',
      frameId: 0,
      frameUrl: 'https://app.example/cb',
      sourceOrigin: 'https://app.example',
      targetOrigin: '*',
      payloadKeys: ['access_token', 'expires_in'],
      containsSensitivePattern: true,
      matchedPatterns: ['access_token'],
      stackTrace: [],
      capturedAt: Date.now(),
    });
    expect(runtimeSensitive.findings.map((f) => f.ruleId)).toContain('PP-006');
  });

  it('PP-007 detects unvalidated event.source.postMessage reply', () => {
    expect(
      analyzeListener(VULNERABLE_FIXTURES.pp007UnvalidatedSourceReply).findings.map((f) => f.ruleId)
    ).toContain('PP-007');
  });
});

describe('Zero-False-Positive (0-FP) Hardened Baselines', () => {
  it.each(Object.entries(SAFE_BASELINES))(
    'produces 0 findings on safe baseline: %s',
    (_name, src) => {
      const res = analyzeListener(src);
      expect(res.findings).toHaveLength(0);
    }
  );

  it('produces 0 findings on benign runtime wildcard telemetry', () => {
    const benign = analyzeOutgoing({
      id: 'out-safe',
      frameId: 0,
      frameUrl: 'https://widget.example',
      sourceOrigin: 'https://widget.example',
      targetOrigin: '*',
      payloadKeys: ['type', 'height'],
      containsSensitivePattern: false,
      matchedPatterns: [],
      stackTrace: [],
      capturedAt: Date.now(),
    });
    expect(benign.findings).toHaveLength(0);
  });
});
