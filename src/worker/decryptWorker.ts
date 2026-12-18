// src/worker/decryptWorker.ts
// Isolated, stateless, decrypt-only Web Worker for DataVault (.vlt and V5/V6/V3 .dat).
// Executes key parsing, RAM subkey derivation, and AEAD decryption off the main thread
// with deterministic Uint8Array zeroization and zero-copy ArrayBuffer transfers.

import {
  generateVaultId,
  parseMasterKeyInput,
  zeroize,
} from '../crypto/keyDerivation';
import {
  decryptDataVaultFile,
  type DecryptedFileResult,
} from '../crypto/vltParser';
import type {
  DecryptErrorCode,
  DecryptFileRequest,
  DecryptPhase,
  ValidateKeyRequest,
  WorkerRequestMessage,
  WorkerResponseMessage,
} from './workerTypes';

interface WorkerScopeLike {
  onmessage: ((event: MessageEvent<WorkerRequestMessage>) => void) | null;
  postMessage(message: WorkerResponseMessage, transfer?: Transferable[]): void;
}

const workerScope = self as unknown as WorkerScopeLike;

const PROGRESS_THROTTLE_MS = 50;

let activeRequestId: string | null = null;
const cancelledRequestIds = new Set<string>();

class OperationCancelledError extends Error {
  constructor() {
    super('Decryption was cancelled.');
    this.name = 'OperationCancelledError';
  }
}

function isWebCryptoAvailable(): boolean {
  return (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.subtle !== 'undefined'
  );
}

function postResponse(
  message: WorkerResponseMessage,
  transfer?: Transferable[]
): void {
  if (transfer && transfer.length > 0) {
    workerScope.postMessage(message, transfer);
  } else {
    workerScope.postMessage(message);
  }
}

function postProgress(
  requestId: string,
  phase: DecryptPhase,
  processedBytes: number,
  totalBytes: number
): void {
  const safeTotal = Math.max(totalBytes, 1);
  const clamped = Math.min(Math.max(processedBytes, 0), safeTotal);
  const percent = Math.min(100, Math.round((clamped / safeTotal) * 100));

  postResponse({
    type: 'PROGRESS',
    requestId,
    phase,
    percent,
    processedBytes: clamped,
    totalBytes: safeTotal,
  });
}

function assertNotCancelled(requestId: string): void {
  if (cancelledRequestIds.has(requestId)) {
    throw new OperationCancelledError();
  }
}

function classifyError(err: unknown): {
  code: DecryptErrorCode;
  message: string;
} {
  if (err instanceof OperationCancelledError) {
    return {
      code: 'CANCELLED',
      message: 'Decryption cancelled and temporary memory wiped.',
    };
  }

  const rawMessage = err instanceof Error ? err.message : '';
  const lower = rawMessage.toLowerCase();

  if (
    lower.includes('recovery phrase') ||
    lower.includes('share key') ||
    lower.includes('hex key') ||
    lower.includes('enter a 24-word')
  ) {
    return {
      code: 'INVALID_KEY',
      message: rawMessage,
    };
  }

  if (lower.includes('authentication failed')) {
    return {
      code: 'AUTH_FAILED',
      message: rawMessage,
    };
  }

  if (
    lower.includes('legacy password-encrypted') ||
    lower.includes('unsupported') ||
    lower.includes('unrecognized datavault file header')
  ) {
    return {
      code: 'UNSUPPORTED_FORMAT',
      message: rawMessage,
    };
  }

  if (
    lower.includes('corrupted') ||
    lower.includes('truncated') ||
    lower.includes('empty') ||
    lower.includes('too short') ||
    lower.includes('magic signature') ||
    lower.includes('invalid tink') ||
    lower.includes('invalid aes-gcm') ||
    lower.includes('exceeds maximum')
  ) {
    return {
      code: 'CORRUPTED_FILE',
      message: rawMessage,
    };
  }

  return {
    code: 'UNKNOWN',
    message:
      rawMessage.length > 0 && rawMessage.length <= 240
        ? rawMessage
        : 'Decryption failed unexpectedly. Verify your key and file integrity.',
  };
}

/**
 * Extracts ownership-safe ArrayBuffers for zero-copy transfer to the main thread.
 * If any chunk is a sub-slice of a larger buffer, copies it into an exact-size buffer
 * and zeroes the source slice immediately.
 */
function extractTransferableBuffers(
  chunks: Uint8Array<ArrayBuffer>[]
): ArrayBuffer[] {
  const seen = new Set<ArrayBuffer>();
  const buffers: ArrayBuffer[] = [];

  for (const chunk of chunks) {
    if (chunk.byteLength === 0) {
      continue;
    }

    let buffer: ArrayBuffer;
    if (
      chunk.byteOffset === 0 &&
      chunk.byteLength === chunk.buffer.byteLength &&
      !seen.has(chunk.buffer)
    ) {
      buffer = chunk.buffer;
    } else {
      const exact = new Uint8Array(new ArrayBuffer(chunk.byteLength));
      exact.set(chunk);
      chunk.fill(0);
      buffer = exact.buffer;
    }

    seen.add(buffer);
    buffers.push(buffer);
  }

  return buffers;
}

function zeroizeArrayBuffers(buffers: ArrayBuffer[]): void {
  for (const buf of buffers) {
    if (buf.byteLength > 0) {
      new Uint8Array(buf).fill(0);
    }
  }
}

async function handleValidateKey(request: ValidateKeyRequest): Promise<void> {
  let keyBytes: Uint8Array | null = null;
  try {
    const parsed = parseMasterKeyInput(request.keyInput, request.expectedMode);
    keyBytes = parsed.keyBytes;

    let vaultId: string | undefined;
    if (isWebCryptoAvailable()) {
      vaultId = await generateVaultId(keyBytes);
    }

    postResponse({
      type: 'KEY_VALIDATED',
      requestId: request.requestId,
      valid: true,
      source: parsed.source,
      vaultId,
    });
  } catch (err) {
    const classified = classifyError(err);
    postResponse({
      type: 'KEY_VALIDATED',
      requestId: request.requestId,
      valid: false,
      error: classified.message,
    });
  } finally {
    zeroize(keyBytes);
  }
}

async function handleDecryptFile(request: DecryptFileRequest): Promise<void> {
  if (!isWebCryptoAvailable()) {
    postResponse({
      type: 'ERROR',
      requestId: request.requestId,
      code: 'WEBCRYPTO_UNAVAILABLE',
      message:
        'WebCrypto (crypto.subtle) is unavailable in this browser context. Open this decryptor over HTTPS, localhost, or a supported local browser context.',
    });
    return;
  }

  if (activeRequestId !== null) {
    postResponse({
      type: 'ERROR',
      requestId: request.requestId,
      code: 'BUSY',
      message: 'Another decryption is already running. Wait for it to finish or cancel it first.',
    });
    return;
  }

  if (!request.file || request.file.size <= 0) {
    postResponse({
      type: 'ERROR',
      requestId: request.requestId,
      code: 'CORRUPTED_FILE',
      message: 'Selected file is empty.',
    });
    return;
  }

  activeRequestId = request.requestId;
  const startedAt = performance.now();
  const declaredSize = request.file.size;

  let masterKeyBytes: Uint8Array | null = null;
  let ciphertextBytes: Uint8Array | null = null;
  let result: DecryptedFileResult | null = null;
  let transferred = false;

  try {
    assertNotCancelled(request.requestId);
    postProgress(request.requestId, 'DERIVING_KEY', 0, declaredSize);

    const parsedKey = parseMasterKeyInput(request.keyInput, request.expectedMode);
    masterKeyBytes = parsedKey.keyBytes;
    const vaultId = await generateVaultId(masterKeyBytes);

    assertNotCancelled(request.requestId);
    postProgress(request.requestId, 'READING', 0, declaredSize);

    const rawFileBuffer = await request.file.arrayBuffer();
    ciphertextBytes = new Uint8Array(rawFileBuffer);

    assertNotCancelled(request.requestId);
    postProgress(request.requestId, 'DECRYPTING', 0, ciphertextBytes.byteLength);

    let lastProgressAt = 0;
    let lastPercent = -1;

    result = await decryptDataVaultFile(
      ciphertextBytes,
      masterKeyBytes,
      (processedBytes, totalBytes) => {
        assertNotCancelled(request.requestId);
        const now = performance.now();
        const safeTotal = Math.max(totalBytes, 1);
        const percent = Math.min(100, Math.round((processedBytes / safeTotal) * 100));

        if (
          percent === 100 ||
          (percent !== lastPercent && now - lastProgressAt >= PROGRESS_THROTTLE_MS)
        ) {
          lastProgressAt = now;
          lastPercent = percent;
          postProgress(request.requestId, 'DECRYPTING', processedBytes, safeTotal);
        }
      }
    );

    assertNotCancelled(request.requestId);
    postProgress(
      request.requestId,
      'FINALIZING',
      ciphertextBytes.byteLength,
      ciphertextBytes.byteLength
    );

    const plaintextBuffers = extractTransferableBuffers(result.plaintextChunks);
    const elapsedMs = Math.max(1, Math.round(performance.now() - startedAt));

    try {
      postResponse(
        {
          type: 'RESULT',
          requestId: request.requestId,
          containerType: result.containerType,
          innerDatFormat: result.innerDatFormat,
          fileName: result.fileName,
          relativePath: result.relativePath,
          plaintextBuffers,
          plaintextByteLength: result.plaintextByteLength,
          timestamp: result.timestamp,
          contentHash: result.contentHash,
          metadataVersion: result.metadataVersion,
          keySource: parsedKey.source,
          vaultId,
          elapsedMs,
        },
        plaintextBuffers
      );
      transferred = true;
    } catch (postErr) {
      zeroizeArrayBuffers(plaintextBuffers);
      throw postErr;
    }
  } catch (err) {
    const classified = classifyError(err);
    postResponse({
      type: 'ERROR',
      requestId: request.requestId,
      code: classified.code,
      message: classified.message,
    });
  } finally {
    zeroize(masterKeyBytes, ciphertextBytes);
    if (!transferred && result) {
      for (const chunk of result.plaintextChunks) {
        chunk.fill(0);
      }
    }
    cancelledRequestIds.delete(request.requestId);
    if (activeRequestId === request.requestId) {
      activeRequestId = null;
    }
  }
}

workerScope.onmessage = (event: MessageEvent<WorkerRequestMessage>) => {
  const msg = event.data;
  if (!msg || typeof msg !== 'object') {
    return;
  }

  switch (msg.type) {
    case 'VALIDATE_KEY':
      void handleValidateKey(msg);
      break;

    case 'DECRYPT_FILE':
      void handleDecryptFile(msg);
      break;

    case 'CANCEL':
      cancelledRequestIds.add(msg.requestId);
      break;

    case 'WIPE':
      if (activeRequestId !== null) {
        cancelledRequestIds.add(activeRequestId);
      }
      postResponse({
        type: 'WIPED',
        requestId: msg.requestId,
      });
      break;
  }
};