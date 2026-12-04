import type {
  CapturedListener,
  CapturedOutgoingMessage,
  HeaderReachability,
  ListenerAnalysisResult,
  OutgoingAnalysisResult,
  RawHttpHeaders,
} from '@postprobe/core';

export interface FrameRecord {
  frameId: number;
  parentFrameId?: number;
  frameUrl: string;
  origin: string;
  headers?: RawHttpHeaders;
  reachability?: HeaderReachability;
}

export interface TabSessionState {
  tabId: number;
  frames: Record<number, FrameRecord>;
  listeners: ListenerAnalysisResult[];
  outgoing: OutgoingAnalysisResult[];
  updatedAt: number;
}

export interface CaidoBridgeConfig {
  enabled: boolean;
  endpointUrl: string;
  ingestToken: string;
  domainAllowlist: string[];
}

export type MainToIsolatedPayload =
  | {
      kind: 'listener';
      listener: Omit<CapturedListener, 'frameId'>;
    }
  | {
      kind: 'outgoing';
      outgoing: Omit<CapturedOutgoingMessage, 'frameId'>;
    };

export type ContentToBackgroundMessage =
  | {
      type: 'POSTPROBE_CAPTURED_LISTENER';
      listener: Omit<CapturedListener, 'frameId'>;
    }
  | {
      type: 'POSTPROBE_CAPTURED_OUTGOING';
      outgoing: Omit<CapturedOutgoingMessage, 'frameId'>;
    };

export type UiToBackgroundMessage =
  | { type: 'POSTPROBE_GET_STATE'; tabId: number }
  | { type: 'POSTPROBE_CLEAR_TAB'; tabId: number }
  | { type: 'POSTPROBE_GET_CAIDO_CONFIG' }
  | { type: 'POSTPROBE_SET_CAIDO_CONFIG'; config: CaidoBridgeConfig }
  | { type: 'POSTPROBE_SYNC_CAIDO'; tabId: number };
