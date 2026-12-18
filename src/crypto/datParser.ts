// src/crypto/datParser.ts
// Mirrors CryptoUtils.kt (V5 Atomic 0x05, V6 Streaming 0x06) and
// TinkStreamingAeadEncryptionService.kt (V3 Streaming 0x03).

import {
  CONTEXT_LOCAL,
  deriveLeafKey,
  deriveSubKey,
  toWebCryptoBytes,
  zeroize,
} from './keyDerivation';
import {
  decryptTinkStreamingToChunks,
  type ProgressCallback,
} from './tinkStreaming';

export const VERSION_GCM_LEGACY = 0x02;
export const VERSION_STREAMING_AEAD = 0x03;
export const VERSION_GCM_WITH_TYPE_LEGACY = 0x04;
export const VERSION_V5_ATOMIC = 0x05;
export const VERSION_V6_STREAMING = 0x06;

const INTEGRITY_HASH_LENGTH = 32;
const CONTENT_HASH_LENGTH = 32;
const SALT_LENGTH = 16;
const GCM_IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const V5_V6_FIXED_HEADER_LENGTH =
  1 + INTEGRITY_HASH_LENGTH + CONTENT_HASH_LENGTH + SALT_LENGTH + 4; // 85 bytes

const textDecoder = new TextDecoder('utf-8', { fatal: false });

export type DatFormatVersion = 'V5_ATOMIC' | 'V6_STREAMING' | 'V3_STREAMING';

export interface DatEmbeddedMetadata {
  originalName?: string;
  relativePath?: string;
  contentHash?: string;
  metadataVersion?: number;
}

export interface DecryptedDatResult {
  format: DatFormatVersion;
  plaintextChunks: Uint8Array<ArrayBuffer>[];
  plaintextByteLength: number;
  metadata: DatEmbeddedMetadata | null;
}

async function decryptAesGcmRaw(
  keyBytes: Uint8Array,
  ivBytes: Uint8Array,
  ciphertext: Uint8Array,
  errorMessage: string
): Promise<Uint8Array<ArrayBuffer>> {
  if (ivBytes.byteLength !== GCM_IV_LENGTH) {
    throw new Error('Invalid AES-GCM IV length.');
  }
  if (ciphertext.byteLength < GCM_TAG_LENGTH) {
    throw new Error('Corrupted or truncated AES-GCM ciphertext.');
  }

  const keyCopy = toWebCryptoBytes(keyBytes);
  const ivCopy = toWebCryptoBytes(ivBytes);
  const cipherCopy = toWebCryptoBytes(ciphertext);

  try {
    const aesKey = await crypto.subtle.importKey(
      'raw',
      keyCopy,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plainBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivCopy,
        tagLength: 128,
      },
      aesKey,
      cipherCopy
    );
    return new Uint8Array(plainBuffer);
  } catch {
    throw new Error(errorMessage);
  } finally {
    zeroize(keyCopy, ivCopy);
  }
}

function parseEmbeddedMetadataJson(plainBytes: Uint8Array): DatEmbeddedMetadata | null {
  try {
    const parsed = JSON.parse(textDecoder.decode(plainBytes)) as Record<string, unknown>;
    return {
      originalName: typeof parsed.n === 'string' ? parsed.n : undefined,
      relativePath: typeof parsed.p === 'string' ? parsed.p : undefined,
      contentHash: typeof parsed.h === 'string' ? parsed.h : undefined,
      metadataVersion: typeof parsed.v === 'number' ? parsed.v : undefined,
    };
  } catch {
    return null;
  }
}

/**
 * Decrypts a DataVault .dat file (V5 Atomic 0x05, V6 Streaming 0x06, or V3 Streaming 0x03)
 * strictly using the in-RAM 256-bit Master Key or Share Key.
 */
export async function decryptDatFile(
  datBytes: Uint8Array,
  masterKeyBytes: Uint8Array,
  onProgress?: ProgressCallback
): Promise<DecryptedDatResult> {
  if (datBytes.byteLength < 2) {
    throw new Error('Encrypted .dat file is empty or truncated.');
  }

  const version = datBytes[0];

  if (version === VERSION_GCM_LEGACY || version === VERSION_GCM_WITH_TYPE_LEGACY) {
    throw new Error(
      `Legacy password-encrypted .dat format (0x0${version.toString(16)}) is not supported in pure-RAM recovery key mode.`
    );
  }

  if (version === VERSION_STREAMING_AEAD) {
    if (datBytes.byteLength < 1 + SALT_LENGTH + 56) {
      throw new Error('Corrupted or truncated V3 streaming .dat file.');
    }
    const salt = datBytes.subarray(1, 1 + SALT_LENGTH);
    const payload = datBytes.subarray(1 + SALT_LENGTH);
    // Matches TinkStreamingAeadEncryptionService.decryptStream(masterKey, ...):
    // derives leaf key directly from masterKey + salt.
    const leafKey = await deriveLeafKey(masterKeyBytes, salt);
    try {
      const { chunks, totalPlaintextBytes } = await decryptTinkStreamingToChunks(
        leafKey,
        payload,
        new Uint8Array(0),
        onProgress
      );
      return {
        format: 'V3_STREAMING',
        plaintextChunks: chunks,
        plaintextByteLength: totalPlaintextBytes,
        metadata: null,
      };
    } finally {
      zeroize(leafKey);
    }
  }

  if (version !== VERSION_V5_ATOMIC && version !== VERSION_V6_STREAMING) {
    throw new Error(
      `Unsupported .dat encryption version byte: 0x${version.toString(16).padStart(2, '0')}.`
    );
  }

  if (datBytes.byteLength < V5_V6_FIXED_HEADER_LENGTH) {
    throw new Error('Encrypted .dat header is truncated.');
  }

  const view = new DataView(
    datBytes.buffer,
    datBytes.byteOffset,
    datBytes.byteLength
  );

  // Header layout:
  // [0]     version (1B)
  // [1..32] integrityHash (32B)
  // [33..64] contentHash / zeros (32B)
  // [65..80] salt (16B)
  // [81..84] metaLength (4B BE signed int32)
  const saltOffset = 1 + INTEGRITY_HASH_LENGTH + CONTENT_HASH_LENGTH; // 65
  const salt = datBytes.subarray(saltOffset, saltOffset + SALT_LENGTH);
  const metaLength = view.getInt32(saltOffset + SALT_LENGTH, false);

  if (metaLength < 0) {
    throw new Error('Corrupted .dat header: negative metadata length.');
  }

  let cursor = V5_V6_FIXED_HEADER_LENGTH;
  let localBranchKey: Uint8Array | null = null;
  let leafKey: Uint8Array | null = null;
  let metadata: DatEmbeddedMetadata | null = null;

  try {
    localBranchKey = await deriveSubKey(masterKeyBytes, CONTEXT_LOCAL);
    leafKey = await deriveLeafKey(localBranchKey, salt);

    if (metaLength > 0) {
      if (cursor + GCM_IV_LENGTH + metaLength > datBytes.byteLength) {
        throw new Error('Corrupted .dat header: embedded metadata exceeds file size.');
      }
      const metaIv = datBytes.subarray(cursor, cursor + GCM_IV_LENGTH);
      cursor += GCM_IV_LENGTH;
      const encryptedMeta = datBytes.subarray(cursor, cursor + metaLength);
      cursor += metaLength;

      const decryptedMetaBytes = await decryptAesGcmRaw(
        leafKey,
        metaIv,
        encryptedMeta,
        'Authentication failed while decrypting .dat metadata: wrong key or corrupted file.'
      );
      try {
        metadata = parseEmbeddedMetadataJson(decryptedMetaBytes);
      } finally {
        zeroize(decryptedMetaBytes);
      }
    }

    if (version === VERSION_V5_ATOMIC) {
      if (cursor + GCM_IV_LENGTH + GCM_TAG_LENGTH > datBytes.byteLength) {
        throw new Error('Corrupted or truncated V5 .dat payload.');
      }
      const contentIv = datBytes.subarray(cursor, cursor + GCM_IV_LENGTH);
      const contentCiphertext = datBytes.subarray(cursor + GCM_IV_LENGTH);

      const plainBytes = await decryptAesGcmRaw(
        leafKey,
        contentIv,
        contentCiphertext,
        'Authentication failed while decrypting V5 .dat payload: wrong key or corrupted file.'
      );
      onProgress?.(datBytes.byteLength, datBytes.byteLength);

      return {
        format: 'V5_ATOMIC',
        plaintextChunks: [plainBytes],
        plaintextByteLength: plainBytes.byteLength,
        metadata,
      };
    }

    // VERSION_V6_STREAMING (0x06): Tink AES256_GCM_HKDF_4KB starts immediately at cursor
    const streamingPayload = datBytes.subarray(cursor);
    const { chunks, totalPlaintextBytes } = await decryptTinkStreamingToChunks(
      leafKey,
      streamingPayload,
      new Uint8Array(0),
      onProgress
    );

    return {
      format: 'V6_STREAMING',
      plaintextChunks: chunks,
      plaintextByteLength: totalPlaintextBytes,
      metadata,
    };
  } finally {
    zeroize(localBranchKey, leafKey);
  }
}