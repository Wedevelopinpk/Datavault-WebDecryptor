// src/crypto/tinkStreaming.ts
// Native WebCrypto implementation of Google Tink AES256_GCM_HKDF_4KB Streaming AEAD (decrypt-only).
// Wire-format compatible with:
// - TinkCloudSealingService.kt (outer .vlt container)
// - CryptoUtils.kt V6 Streaming (.dat >= 5 MB)
// - TinkStreamingAeadEncryptionService.kt (standalone 0x03 stream)

import { toWebCryptoBytes, zeroize } from './keyDerivation';

// Google Tink StreamingAeadKeyTemplates.AES256_GCM_HKDF_4KB constants:
// derived_key_size = 32, hkdf_hash_type = SHA256, ciphertext_segment_size = 4096
const DERIVED_KEY_SIZE = 32;
const NONCE_PREFIX_SIZE = 7;
const NONCE_SIZE = 12;
const TAG_SIZE = 16;
export const TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE = 1 + DERIVED_KEY_SIZE + NONCE_PREFIX_SIZE; // 40 bytes (0x28)
const CIPHERTEXT_SEGMENT_SIZE = 4096;
const FIRST_SEGMENT_MAX_CIPHERTEXT =
  CIPHERTEXT_SEGMENT_SIZE - TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE; // 4056 bytes
const MAX_SEGMENT_INDEX = 0xffffffff;

export type ProgressCallback = (processedBytes: number, totalBytes: number) => void;

export interface TinkChunkedResult {
  chunks: Uint8Array<ArrayBuffer>[];
  totalPlaintextBytes: number;
}

/**
 * Decrypts a Google Tink AES256_GCM_HKDF_4KB stream (OutputPrefixType.RAW) into plaintext chunks.
 * Returning chunks avoids allocating a second contiguous buffer for large media downloads.
 */
export async function decryptTinkStreamingToChunks(
  ikmBytes: Uint8Array,
  ciphertext: Uint8Array,
  associatedData: Uint8Array = new Uint8Array(0),
  onProgress?: ProgressCallback
): Promise<TinkChunkedResult> {
  if (ikmBytes.byteLength !== DERIVED_KEY_SIZE) {
    throw new Error(`Invalid Tink key length: expected ${DERIVED_KEY_SIZE} bytes.`);
  }

  if (ciphertext.byteLength < TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE + TAG_SIZE) {
    throw new Error('File is truncated or not a valid Tink Streaming AEAD ciphertext.');
  }

  const headerLength = ciphertext[0];
  if (headerLength !== TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE) {
    throw new Error(
      `Unsupported Tink stream header length: ${headerLength} (expected ${TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE}).`
    );
  }

  const salt = toWebCryptoBytes(
    ciphertext.subarray(1, 1 + DERIVED_KEY_SIZE)
  );
  const noncePrefix = ciphertext.subarray(
    1 + DERIVED_KEY_SIZE,
    TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE
  );
  const info = toWebCryptoBytes(associatedData);
  const ikmCopy = toWebCryptoBytes(ikmBytes);

  let aesKey: CryptoKey;
  try {
    // RFC 5869 HKDF-SHA256(ikm, salt = header.salt, info = associatedData, L = 32)
    const hkdfBaseKey = await crypto.subtle.importKey(
      'raw',
      ikmCopy,
      'HKDF',
      false,
      ['deriveKey']
    );

    aesKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt,
        info,
      },
      hkdfBaseKey,
      {
        name: 'AES-GCM',
        length: 256,
      },
      false,
      ['decrypt']
    );
  } finally {
    zeroize(ikmCopy, salt);
  }

  const chunks: Uint8Array<ArrayBuffer>[] = [];
  let totalPlaintextBytes = 0;
  let offset = TINK_AES256_GCM_HKDF_4KB_HEADER_SIZE;
  let segmentIndex = 0;
  const totalBytes = ciphertext.byteLength;

  const ivBuffer = new ArrayBuffer(NONCE_SIZE);
  const iv = new Uint8Array(ivBuffer);
  const ivView = new DataView(ivBuffer);
  iv.set(noncePrefix, 0);

  try {
    while (offset < totalBytes) {
      if (segmentIndex > MAX_SEGMENT_INDEX) {
        throw new Error('Ciphertext exceeds maximum Tink 32-bit segment counter.');
      }

      const maxSegmentLen =
        segmentIndex === 0 ? FIRST_SEGMENT_MAX_CIPHERTEXT : CIPHERTEXT_SEGMENT_SIZE;
      const remaining = totalBytes - offset;
      const segLen = Math.min(remaining, maxSegmentLen);
      const isLast = offset + segLen === totalBytes;

      if (segLen < TAG_SIZE) {
        throw new Error('Corrupted or truncated Tink ciphertext segment.');
      }

      // Tink nonce layout: [7B noncePrefix][4B BE uint32 segmentIndex][1B lastSegmentFlag]
      ivView.setUint32(NONCE_PREFIX_SIZE, segmentIndex, false);
      iv[NONCE_SIZE - 1] = isLast ? 0x01 : 0x00;

      const segmentCiphertext = toWebCryptoBytes(
        ciphertext.subarray(offset, offset + segLen)
      );

      let plainBuffer: ArrayBuffer;
      try {
        // In Tink AesGcmHkdfStreaming, associatedData is bound via HKDF info,
        // and each AES-GCM segment uses empty AAD.
        plainBuffer = await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv,
            tagLength: 128,
          },
          aesKey,
          segmentCiphertext
        );
      } catch {
        throw new Error(
          segmentIndex === 0
            ? 'Authentication failed: wrong recovery key / share key, or corrupted file.'
            : `Authentication failed at segment ${segmentIndex}: file is corrupted or tampered.`
        );
      }

      const plainChunk = new Uint8Array(plainBuffer);
      if (plainChunk.byteLength > 0) {
        chunks.push(plainChunk);
        totalPlaintextBytes += plainChunk.byteLength;
      }

      offset += segLen;
      segmentIndex++;

      if (onProgress && (isLast || (segmentIndex & 63) === 0)) {
        onProgress(offset, totalBytes);
      }
    }

    return { chunks, totalPlaintextBytes };
  } catch (err) {
    for (const chunk of chunks) {
      chunk.fill(0);
    }
    throw err;
  } finally {
    iv.fill(0);
  }
}

/**
 * Convenience helper that joins decrypted Tink chunks into a single contiguous Uint8Array.
 */
export async function decryptTinkStreaming(
  ikmBytes: Uint8Array,
  ciphertext: Uint8Array,
  associatedData: Uint8Array = new Uint8Array(0),
  onProgress?: ProgressCallback
): Promise<Uint8Array<ArrayBuffer>> {
  const { chunks, totalPlaintextBytes } = await decryptTinkStreamingToChunks(
    ikmBytes,
    ciphertext,
    associatedData,
    onProgress
  );

  const combined = new Uint8Array(new ArrayBuffer(totalPlaintextBytes));
  let writeOffset = 0;
  try {
    for (const chunk of chunks) {
      combined.set(chunk, writeOffset);
      writeOffset += chunk.byteLength;
    }
    return combined;
  } finally {
    for (const chunk of chunks) {
      chunk.fill(0);
    }
  }
}