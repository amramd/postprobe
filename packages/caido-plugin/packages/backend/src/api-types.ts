import type {
  CapturedListener,
  CapturedOutgoingMessage,
  Finding,
  ListenerAnalysisResult,
  RawHttpHeaders,
} from '@postprobe/core';

export interface StoredListenerRecord {
  id: string;
  projectId: string;
  frameUrl: string;
  origin: string;
  scriptUrl: string | null;
  registrationType: string;
  isBoundRecovered: boolean;
  unwrappedFrom: string | null;
  helperResolved: boolean;
  isNoise: boolean;
  noiseVendor: string | null;
  sourceCode: string;
  headers: RawHttpHeaders | null;
  analysis: ListenerAnalysisResult;
  findingsCount: number;
  maxSeverity: string;
  promoted: boolean;
  capturedAt: number;
}

export interface StoredOutgoingRecord {
  id: string;
  projectId: string;
  frameUrl: string;
  sourceOrigin: string;
  targetOrigin: string;
  outgoing: CapturedOutgoingMessage;
  findings: Finding[];
  capturedAt: number;
}

export interface IngestListenerItem {
  listener: CapturedListener;
  headers?: RawHttpHeaders;
}

export interface IngestOutgoingItem {
  outgoing: CapturedOutgoingMessage;
}

export interface IngestBatchPayload {
  listeners?: IngestListenerItem[];
  outgoing?: IngestOutgoingItem[];
}

export interface PluginStats {
  totalListeners: number;
  helperResolvedCount: number;
  actionableFindings: number;
  noiseCount: number;
}

export interface IngestConfig {
  sentinelHost: string;
  sentinelPath: string;
  ingestToken: string;
}

export type PostProbeBackendAPI = {
  ingestBatch(
    payload: IngestBatchPayload
  ): Promise<{ ingestedListeners: number; ingestedOutgoing: number }>;
  listListeners(): Promise<StoredListenerRecord[]>;
  getListenerDetail(listenerId: string): Promise<StoredListenerRecord | null>;
  enrichListener(listenerId: string): Promise<StoredListenerRecord | null>;
  promoteFinding(
    listenerId: string
  ): Promise<{ promotedCount: number; skippedDuplicates: number }>;
  clearProject(): Promise<{ ok: boolean }>;
  getStats(): Promise<PluginStats>;
  getIngestConfig(): Promise<IngestConfig>;
  setIngestConfig(config: Partial<IngestConfig>): Promise<IngestConfig>;
};
