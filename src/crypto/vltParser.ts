// src/crypto/vltParser.ts
// Mirrors TinkCloudSealingService.kt, VaultContainer.kt, and VltContainerShareHelper.kt.
// Provides both .vlt container decryption and unified filename-independent auto-detection (.vlt or .dat).

import {
  CONTEXT_CLOUD,
  deriveSubKey,
  zeroize,
} from './keyDerivation';
import {
  decryptDatFile,
  VERSION_GCM_LEGACY,
  VERSION_GCM_WITH_TYPE_LEGACY,
  VERSION_STREAMING_AEAD,
  VERSION_V5_ATOMIC,
  VERSION_V6_STREAMING,
  type DatFormatVersion,
} from './datParser';
import {
  decryptTinkStreaming,
  TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE,
  type ProgressCallback,
} from './tinkStreaming';

const DVLT_MAGIC = [0x44, 0x56, 0x4c, 0x54] as const; // "DVLT"
const DVLT_VERSION = 0x01;
const DVLT_MIN_HEADER_BYTES = 9; // 4B magic + 1B version + 4B metaLength

const textDecoder = new TextDecoder('utf-8', { fatal: false });

export interface VaultContainerMetadata {
  originalName?: string;
  path?: string;
  timestamp?: number;
  size?: number;
  contentHash?: string;
  version?: number;
}

export interface DecryptedFileResult {
  containerType: 'VLT' | 'DAT';
  innerDatFormat: DatFormatVersion;
  fileName: string;
  relativePath: string;
  plaintextChunks: Uint8Array<ArrayBuffer>[];
  plaintextByteLength: number;
  timestamp?: number;
  contentHash?: string;
  metadataVersion?: number;
}

/**
 * Mirrors VltContainerShareHelper.sanitizeExternalFileName() plus desktop-safe character stripping
 * so downloaded plaintext files never trigger path traversal or invalid-filename errors.
 */
export function sanitizeExternalFileName(rawName?: string | null): string {
  const cleaned = (rawName ?? '')
    .replace(/\\/g, '/')
    .split('/')
    .pop()
    ?.replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/[:*?"<>|]/g, '_')
    .replace(/\.\./g, '_')
    .trim()
    .replace(/^\.+/, '') ?? '';

  if (cleaned.length > 0) {
    return cleaned;
  }

  const randomHex = Array.from(crypto.getRandomValues(new Uint8Array(4)))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `decrypted_file_${randomHex}`;
}

function parseVaultMetadataJson(metaBytes: Uint8Array): VaultContainerMetadata | null {
  if (metaBytes.byteLength === 0) return null;
  try {
    const raw = JSON.parse(textDecoder.decode(metaBytes)) as Record<string, unknown>;
    return {
      originalName:
        typeof raw.originalName === 'string'
          ? raw.originalName
          : typeof raw.n === 'string'
            ? raw.n
            : undefined,
      path:
        typeof raw.path === 'string'
          ? raw.path
          : typeof raw.p === 'string'
            ? raw.p
            : undefined,
      timestamp: typeof raw.timestamp === 'number' ? raw.timestamp : undefined,
      size: typeof raw.size === 'number' ? raw.size : undefined,
      contentHash:
        typeof raw.contentHash === 'string'
          ? raw.contentHash
          : typeof raw.h === 'string'
            ? raw.h
            : undefined,
      version:
        typeof raw.version === 'number'
          ? raw.version
          : typeof raw.v === 'number'
            ? raw.v
            : undefined,
    };
  } catch {
    return null;
  }
}

/**
 * Parses the inner VaultContainer ("DVLT" v0x01) byte stream after Tink unsealing.
 */
export function unpackVaultContainer(unsealedBytes: Uint8Array): {
  metadata: VaultContainerMetadata | null;
  innerDatBytes: Uint8Array;
} {
  if (unsealedBytes.byteLength < DVLT_MIN_HEADER_BYTES) {
    throw new Error('Unsealed container is too short to be a valid DVLT file.');
  }

  for (let i = 0; i < DVLT_MAGIC.length; i++) {
    if (unsealedBytes[i] !== DVLT_MAGIC[i]) {
      throw new Error(
        'Decrypted Tink stream is missing the "DVLT" magic signature (not a .vlt file container).'
      );
    }
  }

  const version = unsealedBytes[4];
  if (version !== DVLT_VERSION) {
    throw new Error(`Unsupported DVLT container version: ${version}.`);
  }

  const view = new DataView(
    unsealedBytes.buffer,
    unsealedBytes.byteOffset,
    unsealedBytes.byteLength
  );
  const metadataLength = view.getInt32(5, false);

  if (
    metadataLength < 0 ||
    DVLT_MIN_HEADER_BYTES + metadataLength > unsealedBytes.byteLength
  ) {
    throw new Error('Corrupted DVLT container: invalid metadata length.');
  }

  const metaBytes = unsealedBytes.subarray(
    DVLT_MIN_HEADER_BYTES,
    DVLT_MIN_HEADER_BYTES + metadataLength
  );
  const innerDatBytes = unsealedBytes.subarray(
    DVLT_MIN_HEADER_BYTES + metadataLength
  );

  if (innerDatBytes.byteLength === 0) {
    throw new Error('DVLT container unpacked empty payload.');
  }

  return {
    metadata: parseVaultMetadataJson(metaBytes),
    innerDatBytes,
  };
}

/**
 * Unseals a Tink-encrypted .vlt container (CONTEXT_CLOUD), unpacks VaultContainer ("DVLT"),
 * and decrypts the inner .dat file (CONTEXT_LOCAL -> leafKey) completely in RAM.
 */
export async function decryptVltContainer(
  vltBytes: Uint8Array,
  masterKeyBytes: Uint8Array,
  onProgress?: ProgressCallback
): Promise<DecryptedFileResult> {
  const totalWork = vltBytes.byteLength * 2;
  let cloudBranchKey: Uint8Array | null = null;
  let unsealedContainerBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    cloudBranchKey = await deriveSubKey(masterKeyBytes, CONTEXT_CLOUD);

    // Stage 1 (0% -> 50%): Unseal outer Tink AES256_GCM_HKDF_4KB stream
    unsealedContainerBytes = await decryptTinkStreaming(
      cloudBranchKey,
      vltBytes,
      new Uint8Array(0),
      onProgress
        ? (done, total) => {
            const half = Math.floor((done / Math.max(total, 1)) * vltBytes.byteLength);
            onProgress(half, totalWork);
          }
        : undefined
    );

    const { metadata: containerMeta, innerDatBytes } = unpackVaultContainer(
      unsealedContainerBytes
    );

    // Stage 2 (50% -> 100%): Decrypt inner .dat (V5 Atomic / V6 Streaming / V3 Streaming)
    const datResult = await decryptDatFile(
      innerDatBytes,
      masterKeyBytes,
      onProgress
        ? (done, total) => {
            const secondHalf = Math.floor(
              (done / Math.max(total, 1)) * vltBytes.byteLength
            );
            onProgress(vltBytes.byteLength + secondHalf, totalWork);
          }
        : undefined
    );

    const resolvedName = sanitizeExternalFileName(
      containerMeta?.originalName?.trim() || datResult.metadata?.originalName?.trim()
    );

    onProgress?.(totalWork, totalWork);

    return {
      containerType: 'VLT',
      innerDatFormat: datResult.format,
      fileName: resolvedName,
      relativePath: containerMeta?.path || datResult.metadata?.relativePath || '',
      plaintextChunks: datResult.plaintextChunks,
      plaintextByteLength: datResult.plaintextByteLength,
      timestamp: containerMeta?.timestamp,
      contentHash: containerMeta?.contentHash || datResult.metadata?.contentHash,
      metadataVersion:
        containerMeta?.version ?? datResult.metadata?.metadataVersion,
    };
  } finally {
    zeroize(cloudBranchKey, unsealedContainerBytes);
  }
}

/**
 * Unified filename-independent entry point:
 * inspects the leading header byte (0x28 Tink vs 0x05/0x06/0x03 .dat) so renamed files still decrypt cleanly.
 */
export async function decryptDataVaultFile(
  fileBytes: Uint8Array,
  masterKeyBytes: Uint8Array,
  onProgress?: ProgressCallback
): Promise<DecryptedFileResult> {
  if (fileBytes.byteLength === 0) {
    throw new Error('Selected file is empty.');
  }

  const firstByte = fileBytes[0];

  if (firstByte === TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE) {
    return decryptVltContainer(fileBytes, masterKeyBytes, onProgress);
  }

  if (
    firstByte === VERSION_V5_ATOMIC ||
    firstByte === VERSION_V6_STREAMING ||
    firstByte === VERSION_STREAMING_AEAD
  ) {
    const datResult = await decryptDatFile(fileBytes, masterKeyBytes, onProgress);
    return {
      containerType: 'DAT',
      innerDatFormat: datResult.format,
      fileName: sanitizeExternalFileName(datResult.metadata?.originalName),
      relativePath: datResult.metadata?.relativePath || '',
      plaintextChunks: datResult.plaintextChunks,
      plaintextByteLength: datResult.plaintextByteLength,
      contentHash: datResult.metadata?.contentHash,
      metadataVersion: datResult.metadata?.metadataVersion,
    };
  }

  if (firstByte === VERSION_GCM_LEGACY || firstByte === VERSION_GCM_WITH_TYPE_LEGACY) {
    throw new Error(
      `Legacy password-encrypted .dat format (0x0${firstByte.toString(16)}) is not supported in pure-RAM recovery key mode.`
    );
  }

  throw new Error(
    `Unrecognized DataVault file header (leading byte 0x${firstByte.toString(16).padStart(2, '0')}). Expected a .vlt container or V5/V6 .dat file.`
  );
}