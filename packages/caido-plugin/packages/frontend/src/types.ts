import type { Caido } from '@caido/sdk-frontend';
import type {
  IngestConfig,
  PostProbeBackendAPI,
  StoredListenerRecord,
} from '../../backend/src/api-types';

export type FrontendSDK = Caido<PostProbeBackendAPI>;
export type StoredListenerDTO = StoredListenerRecord;
export type { IngestConfig };
