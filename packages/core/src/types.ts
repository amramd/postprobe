import type { Program, Node as EstreeNode } from 'estree';

export type RegistrationType = 'addEventListener' | 'onmessage' | 'messagePort';

export interface CapturedListener {
  id: string;
  frameId: number;
  frameUrl: string;
  origin: string;
  parentOrigin?: string;
  registrationType: RegistrationType;
  sourceCode: string;
  isBoundRecovered: boolean;
  unwrappedFrom?: string;
  scriptUrl?: string;
  line?: number;
  column?: number;
  stackTrace: string[];
  capturedAt: number;
}

export interface CapturedOutgoingMessage {
  id: string;
  frameId: number;
  frameUrl: string;
  sourceOrigin: string;
  targetOrigin: string;
  payloadKeys: string[];
  containsSensitivePattern: boolean;
  matchedPatterns: string[];
  stackTrace: string[];
  capturedAt: number;
}

export interface HeaderReachability {
  xFrameOptions?: string;
  cspFrameAncestors?: string;
  coop?: string;
  frameable: 'yes' | 'same-origin' | 'no' | 'unknown';
  popupReachable: 'yes' | 'isolated' | 'unknown';
  riskMultiplier: 'high' | 'medium' | 'low';
}

export type SinkCategory =
  | 'dom-xss'
  | 'navigation'
  | 'state-action'
  | 'data-disclosure'
  | 'storage'
  | 'unknown';

export interface SinkFlow {
  category: SinkCategory;
  sinkName: string;
  expression: string;
  line: number;
  taintedFrom: string[];
}

export type RuleId =
  | 'PP-001'
  | 'PP-002'
  | 'PP-003'
  | 'PP-004'
  | 'PP-005'
  | 'PP-006'
  | 'PP-007';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface FindingEvidence {
  codeSnippet: string;
  line?: number;
  column?: number;
  bypassExample?: string;
  filePath?: string;
}

export interface FindingRemediation {
  explanation: string;
  patchedCode: string;
}

export interface Finding {
  ruleId: RuleId;
  title: string;
  severity: Severity;
  confidence: 'high' | 'medium' | 'low';
  cwe: string;
  summary: string;
  evidence: FindingEvidence;
  sinks: SinkFlow[];
  reachability?: HeaderReachability;
  remediation: FindingRemediation;
  helperResolved?: boolean;
}

export interface SchemaProperty {
  type: string;
  enumValues?: string[];
  nested?: ExtractedMessageSchema;
}

export interface ExtractedMessageSchema {
  properties: Record<string, SchemaProperty>;
  requiresJsonParse: boolean;
  branches: string[];
  typescriptInterface: string;
}

export interface NoiseClassification {
  isNoise: boolean;
  vendor?: string;
  reason?: string;
}

export interface RawHttpHeaders {
  xFrameOptions?: string;
  contentSecurityPolicy?: string;
  crossOriginOpenerPolicy?: string;
}

export interface CodeAnnotation {
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
  kind: 'origin-safe' | 'origin-unsafe' | 'taint' | 'sink';
  label: string;
}

export interface ParsedHandler {
  ast: Program;
  functionNode: EstreeNode;
  bodyNode: EstreeNode;
  eventParamName?: string;
  destructuredOriginNames: string[];
  destructuredDataNames: string[];
  destructuredSourceNames: string[];
  lineOffset: number;
  unparseable?: 'native-code' | 'syntax-error';
  errorMessage?: string;
}

export interface RegexDefect {
  kind:
    | 'missing-start-anchor'
    | 'missing-end-anchor'
    | 'unescaped-dot'
    | 'alternation-precedence'
    | 'wildcard-suffix-prefix'
    | 'implicit-search-regex'
    | 'parse-error';
  message: string;
  bypassExample: string;
}

export interface RegexInspectionResult {
  pattern: string;
  flags: string;
  isSafe: boolean;
  defects: RegexDefect[];
}

export interface HelperResolutionResult {
  resolved: boolean;
  helperName: string;
  isStrictSafe: boolean;
  findings: Finding[];
  checkType: 'strict' | 'weak-match' | 'flawed-regex' | 'null-origin' | 'unknown';
}

export interface AnalyzeListenerOptions {
  bundleSource?: string;
  bundleAst?: Program;
  sourceMap?: string;
  headers?: RawHttpHeaders;
  frameOrigin?: string;
  isSandboxed?: boolean;
  scriptUrl?: string;
  filePath?: string;
  lineOffset?: number;
  listener?: CapturedListener;
  noiseCheck?: boolean;
}

export interface ListenerAnalysisResult {
  listener?: CapturedListener;
  findings: Finding[];
  sinks: SinkFlow[];
  schema: ExtractedMessageSchema;
  noise: NoiseClassification;
  reachability?: HeaderReachability;
  unparseable?: 'native-code' | 'syntax-error';
  annotations: CodeAnnotation[];
  helperResolved?: boolean;
  originalLocation?: {
    source: string | null;
    line: number | null;
    column: number | null;
  };
}

export interface OutgoingAnalysisResult {
  message?: CapturedOutgoingMessage;
  findings: Finding[];
}

export interface BundleAnalysisResult {
  listenersAnalyzed: number;
  outgoingAnalyzed: number;
  findings: Finding[];
  listenerResults: ListenerAnalysisResult[];
  outgoingResults: OutgoingAnalysisResult[];
}
