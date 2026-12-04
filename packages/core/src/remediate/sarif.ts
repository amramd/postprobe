import type { Finding, RuleId, Severity } from '../types.js';

interface SarifRuleDescriptor {
  id: RuleId;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri: string;
  properties: {
    tags: string[];
    'security-severity': string;
  };
}

const RULE_DESCRIPTORS: Record<RuleId, SarifRuleDescriptor> = {
  'PP-001': {
    id: 'PP-001',
    name: 'MissingOriginValidation',
    shortDescription: { text: 'Missing origin validation in postMessage listener' },
    fullDescription: {
      text: 'The message listener consumes event.data without verifying event.origin or event.source.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/345.html',
    properties: { tags: ['security', 'postmessage', 'CWE-345', 'CWE-940'], 'security-severity': '9.1' },
  },
  'PP-002': {
    id: 'PP-002',
    name: 'WeakOriginComparison',
    shortDescription: { text: 'Weak substring, prefix, or suffix origin validation' },
    fullDescription: {
      text: 'Validating event.origin with startsWith, endsWith, includes, or indexOf allows domain spoofing.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/346.html',
    properties: { tags: ['security', 'postmessage', 'CWE-346'], 'security-severity': '8.2' },
  },
  'PP-003': {
    id: 'PP-003',
    name: 'FlawedRegexOriginGuard',
    shortDescription: { text: 'Flawed regular expression origin guard' },
    fullDescription: {
      text: 'The regular expression guarding event.origin has missing anchors, unescaped dots, or alternation precedence flaws.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/185.html',
    properties: { tags: ['security', 'postmessage', 'CWE-185'], 'security-severity': '8.0' },
  },
  'PP-004': {
    id: 'PP-004',
    name: 'NullOriginPitfall',
    shortDescription: { text: 'Null or opaque origin trust pitfall' },
    fullDescription: {
      text: 'Trusting serialized "null" origin or unguarded window.origin permits sandboxed/data iframe bypasses.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/346.html',
    properties: { tags: ['security', 'postmessage', 'CWE-346'], 'security-severity': '6.5' },
  },
  'PP-005': {
    id: 'PP-005',
    name: 'ControlFlowGuardBypass',
    shortDescription: { text: 'Ineffective or partial origin validation control flow' },
    fullDescription: {
      text: 'The origin guard fails to terminate execution (missing return/throw) or leaves data-consuming branches unguarded.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/345.html',
    properties: { tags: ['security', 'postmessage', 'CWE-345'], 'security-severity': '8.8' },
  },
  'PP-006': {
    id: 'PP-006',
    name: 'WildcardTargetSensitiveDisclosure',
    shortDescription: { text: 'Wildcard targetOrigin "*" used with sensitive payload' },
    fullDescription: {
      text: 'Sending tokens, credentials, or sensitive fields via postMessage(..., "*") leaks data to any embedded or opener frame.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/200.html',
    properties: { tags: ['security', 'postmessage', 'CWE-200'], 'security-severity': '7.5' },
  },
  'PP-007': {
    id: 'PP-007',
    name: 'UnvalidatedSourceReply',
    shortDescription: { text: 'Unvalidated event.source reply or trust' },
    fullDescription: {
      text: 'Replying via event.source.postMessage without strict origin validation or with wildcard targetOrigin.',
    },
    helpUri: 'https://cwe.mitre.org/data/definitions/345.html',
    properties: { tags: ['security', 'postmessage', 'CWE-345'], 'security-severity': '7.8' },
  },
};

function severityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export interface SarifExportOptions {
  toolVersion?: string;
  baseUri?: string;
}

/**
 * Serialize PostProbe findings to a valid SARIF 2.1.0 JSON document.
 */
export function toSarif(findings: Finding[], options: SarifExportOptions = {}): Record<string, unknown> {
  const usedRuleIds = new Set<RuleId>(findings.map((f) => f.ruleId));
  const rules = [...usedRuleIds].map((id) => RULE_DESCRIPTORS[id]);

  const results = findings.map((f) => {
    const uri = f.evidence.filePath ?? 'unknown-source.js';
    const startLine = Math.max(1, f.evidence.line ?? 1);
    const startColumn = Math.max(1, (f.evidence.column ?? 0) + 1);

    const bypassText = f.evidence.bypassExample
      ? ` Bypass example: ${f.evidence.bypassExample}.`
      : '';

    return {
      ruleId: f.ruleId,
      level: severityToSarifLevel(f.severity),
      message: {
        text: `${f.title}: ${f.summary}${bypassText} Remediation: ${f.remediation.explanation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
            },
            region: {
              startLine,
              startColumn,
              snippet: {
                text: f.evidence.codeSnippet,
              },
            },
          },
        },
      ],
      properties: {
        severity: f.severity,
        confidence: f.confidence,
        cwe: f.cwe,
        sinks: f.sinks.map((s) => `${s.category}:${s.sinkName}`),
        helperResolved: f.helperResolved ?? false,
      },
    };
  });

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PostProbe',
            version: options.toolVersion ?? '0.1.0',
            informationUri: 'https://github.com/postprobe/postprobe',
            rules,
          },
        },
        results,
      },
    ],
  };
}
