import type { Finding, Severity } from '../types.js';

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/**
 * Generate a structured Markdown security audit report from PostProbe findings.
 */
export function toMarkdownReport(findings: Finding[], title = 'PostProbe Security Audit Report'): string {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    counts[f.severity]++;
  }

  const sorted = [...findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );

  const lines: string[] = [
    `# ${title}`,
    '',
    `Total findings: **${findings.length}**`,
    '',
    '| Severity | Count |',
    '| :--- | ---: |',
    `| Critical | ${counts.critical} |`,
    `| High | ${counts.high} |`,
    `| Medium | ${counts.medium} |`,
    `| Low | ${counts.low} |`,
    `| Info | ${counts.info} |`,
    '',
  ];

  if (sorted.length === 0) {
    lines.push('No `postMessage` security vulnerabilities detected.');
    return lines.join('\n');
  }

  lines.push('## Findings', '');

  sorted.forEach((f, idx) => {
    const loc = f.evidence.filePath
      ? `${f.evidence.filePath}:${f.evidence.line ?? 1}`
      : `Line ${f.evidence.line ?? 1}`;
    lines.push(
      `### ${idx + 1}. [${f.ruleId}] ${f.title} (${f.severity.toUpperCase()})`,
      '',
      `- **Location:** \`${loc}\``,
      `- **CWE:** ${f.cwe} | **Confidence:** ${f.confidence}${f.helperResolved ? ' | **Helper Resolved:** yes' : ''}`,
      `- **Summary:** ${f.summary}`
    );

    if (f.evidence.bypassExample) {
      lines.push(`- **Bypass Counterexample:** \`${f.evidence.bypassExample}\``);
    }
    if (f.reachability) {
      lines.push(
        `- **Reachability:** frameable=\`${f.reachability.frameable}\`, popup=\`${f.reachability.popupReachable}\`, riskMultiplier=\`${f.reachability.riskMultiplier}\``
      );
    }
    if (f.sinks.length > 0) {
      lines.push(
        `- **Sinks:** ${f.sinks.map((s) => `\`${s.sinkName}\` (${s.category} @ L${s.line})`).join(', ')}`
      );
    }

    lines.push(
      '',
      '**Evidence:**',
      '```js',
      f.evidence.codeSnippet,
      '```',
      '',
      `**Remediation:** ${f.remediation.explanation}`,
      '```ts',
      f.remediation.patchedCode,
      '```',
      ''
    );
  });

  return lines.join('\n');
}
