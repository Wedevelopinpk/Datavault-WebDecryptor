// src/worker/workerTypes.ts
// Typed message protocol between the UI thread and the isolated decryption Web Worker.

import type { DatFormatVersion } from '../crypto/datParser';
import type { KeySourceType } from '../crypto/keyDerivation';

export type DecryptPhase =
  | 'READING'
  | 'DERIVING_KEY'
  | 'DECRYPTING'
  | 'FINALIZING';

export type DecryptErrorCode =
  | 'INVALID_KEY'
  | 'AUTH_FAILED'
  | 'UNSUPPORTED_FORMAT'
  | 'CORRUPTED_FILE'
  | 'CANCELLED'
  | 'BUSY'
  | 'WEBCRYPTO_UNAVAILABLE'
  | 'UNKNOWN';

// --- Main Thread -> Worker ---

export interface ValidateKeyRequest {
  type: 'VALIDATE_KEY';
  requestId: string;
  keyInput: string;
  expectedMode?: KeySourceType;
}

export interface DecryptFileRequest {
  type: 'DECRYPT_FILE';
  requestId: string;
  file: File;
  keyInput: string;
  expectedMode?: KeySourceType;
}

export interface CancelRequest {
  type: 'CANCEL';
  requestId: string;
}

export interface WipeRequest {
  type: 'WIPE';
  requestId: string;
}

export type WorkerRequestMessage =
  | ValidateKeyRequest
  | DecryptFileRequest
  | CancelRequest
  | WipeRequest;

// --- Worker -> Main Thread ---

export interface KeyValidatedResponse {
  type: 'KEY_VALIDATED';
  requestId: string;
  valid: boolean;
  source?: KeySourceType;
  vaultId?: string;
  error?: string;
}

export interface DecryptProgressResponse {
  type: 'PROGRESS';
  requestId: string;
  phase: DecryptPhase;
  percent: number;
  processedBytes: number;
  totalBytes: number;
}

export interface DecryptResultResponse {
  type: 'RESULT';
  requestId: string;
  containerType: 'VLT' | 'DAT';
  innerDatFormat: DatFormatVersion;
  fileName: string;
  relativePath: string;
  plaintextBuffers: ArrayBuffer[];
  plaintextByteLength: number;
  timestamp?: number;
  contentHash?: string;
  metadataVersion?: number;
  keySource: KeySourceType;
  vaultId: string;
  elapsedMs: number;
}

export interface DecryptErrorResponse {
  type: 'ERROR';
  requestId: string;
  code: DecryptErrorCode;
  message: string;
}

export interface WipeCompleteResponse {
  type: 'WIPED';
  requestId: string;
}

export type WorkerResponseMessage =
  | KeyValidatedResponse
  | DecryptProgressResponse
  | DecryptResultResponse
  | DecryptErrorResponse
  | WipeCompleteResponse;