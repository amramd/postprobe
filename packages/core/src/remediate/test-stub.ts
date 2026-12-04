import type { Finding } from '../types.js';

/**
 * Generate a ready-to-run Vitest regression test stub for a PostProbe finding.
 */
export function generateTestStub(finding: Finding, handlerName = 'messageHandler'): string {
  const untrustedOrigin = finding.evidence.bypassExample ?? 'https://untrusted.example';
  const sinkHint = finding.sinks[0]?.sinkName ?? 'sink';

  if (finding.ruleId === 'PP-006') {
    return `import { describe, expect, it, vi } from 'vitest';

describe('${finding.ruleId}: Outgoing postMessage targetOrigin regression', () => {
  it('never broadcasts sensitive payloads with wildcard targetOrigin "*"', () => {
    const postMessageSpy = vi.fn();
    const targetWindow = { postMessage: postMessageSpy } as unknown as Window;

    // Invoke your sender helper with targetWindow here
    // sendAuthMessage(targetWindow, payload);

    for (const call of postMessageSpy.mock.calls) {
      const targetOrigin = call[1];
      expect(targetOrigin).not.toBe('*');
    }
  });
});
`;
  }

  return `import { describe, expect, it, vi } from 'vitest';

describe('${finding.ruleId}: ${finding.title} regression', () => {
  it('rejects untrusted origin ${untrustedOrigin} without reaching ${sinkHint}', () => {
    const sinkSpy = vi.fn();
    const maliciousEvent = new MessageEvent('message', {
      origin: ${JSON.stringify(untrustedOrigin)},
      data: { html: '<img src=x onerror=alert(1)>', type: 'test' },
    });

    // Replace with your imported ${handlerName}
    // ${handlerName}(maliciousEvent);
    expect(maliciousEvent.origin).toBe(${JSON.stringify(untrustedOrigin)});
    expect(sinkSpy).not.toHaveBeenCalled();
  });
});
`;
}
