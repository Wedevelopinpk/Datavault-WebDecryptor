// src/crypto/keyDerivation.ts
// Mirrors DataVault Android KeyManager.kt, BackupKeyManager.kt, and VltContainerShareHelper.kt
// Pure-RAM, decrypt-only, zero WASM.

import { mnemonicToEntropy } from '@scure/bip39';
import { wordlist as englishWordlist } from '@scure/bip39/wordlists/english.js';

export const CONTEXT_LOCAL = 'LOCAL_ENCRYPTION';
export const CONTEXT_CLOUD = 'CLOUD_ENCRYPTION';
export const CONTEXT_METADATA = 'METADATA_ENCRYPTION';
export const CONTEXT_THUMBNAIL = 'THUMBNAIL_ENCRYPTION';
export const CONTEXT_HASH = 'CONTENT_HASH_KEY';
export const CONTEXT_SYNC = 'SYNC_ENCRYPTION';
export const CONTEXT_TASKS = 'TASK_QUEUE_ENCRYPTION';

export const SHARE_KEY_PREFIX = 'DVK1-';
const SHARE_KEY_RAW_BYTES = 32;
const SHARE_KEY_BASE64_LENGTH = 43;
const EXPECTED_MNEMONIC_WORD_COUNT = 24;

const textEncoder = new TextEncoder();

export type KeySourceType = 'recovery_phrase' | 'share_key' | 'hex_key';

export interface ParsedMasterKey {
  keyBytes: Uint8Array;
  source: KeySourceType;
}

/**
 * Overwrites one or more Uint8Array buffers with zeros in RAM.
 */
export function zeroize(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0);
    }
  }
}

/**
 * Creates a clean ArrayBuffer-backed Uint8Array copy for strict WebCrypto BufferSource typing.
 */
export function toWebCryptoBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

function encodeBase64UrlNoPadding(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function decodeBase64UrlNoPadding(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9\-_]+$/.test(input)) {
    return null;
  }
  const base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (base64.length % 4)) % 4;
  const padded = base64 + '='.repeat(padLen);

  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * Mirrors VltContainerShareHelper.sanitizeShareKeyInput():
 * strips whitespace, line breaks, and zero-width characters while preserving Base64 casing.
 */
export function sanitizeShareKeyInput(rawInput: string): string {
  return rawInput
    .replace(/[\s\u200B\u200C\u200D\uFEFF\u00A0]+/g, '')
    .trim();
}

export function isShareKeyCandidate(rawInput: string): boolean {
  const cleaned = sanitizeShareKeyInput(rawInput);
  return cleaned.toUpperCase().startsWith(SHARE_KEY_PREFIX);
}

/**
 * Mirrors VltContainerShareHelper.parseShareKey():
 * strictly validates "DVK1-" + 43 canonical Base64URL chars -> 32-byte AES-256 key.
 */
export function parseShareKey(rawInput: string): Uint8Array | null {
  const cleaned = sanitizeShareKeyInput(rawInput);
  if (!cleaned.toUpperCase().startsWith(SHARE_KEY_PREFIX)) {
    return null;
  }

  const payload = cleaned.slice(SHARE_KEY_PREFIX.length);
  if (payload.length !== SHARE_KEY_BASE64_LENGTH) {
    return null;
  }
  if (!/^[A-Za-z0-9\-_]{43}$/.test(payload)) {
    return null;
  }

  const rawBytes = decodeBase64UrlNoPadding(payload);
  if (!rawBytes) {
    return null;
  }

  if (rawBytes.byteLength !== SHARE_KEY_RAW_BYTES) {
    zeroize(rawBytes);
    return null;
  }

  // Canonical round-trip check rejects corrupted trailing bits
  const canonical = encodeBase64UrlNoPadding(rawBytes);
  if (canonical !== payload) {
    zeroize(rawBytes);
    return null;
  }

  return rawBytes;
}

/**
 * Mirrors BackupKeyManager.getEntropyFromPhrase():
 * normalizes the 24-word BIP-39 recovery phrase, verifies the 8-bit BIP-39 checksum,
 * and returns the raw 32-byte (256-bit) entropy directly as the AES-256 Master Key.
 */
export function parseRecoveryPhrase(rawPhrase: string): Uint8Array {
  const normalized = rawPhrase.trim().replace(/\s+/g, ' ').toLowerCase();
  const words = normalized.length > 0 ? normalized.split(' ') : [];

  if (words.length !== EXPECTED_MNEMONIC_WORD_COUNT) {
    throw new Error(
      `Recovery phrase must contain exactly ${EXPECTED_MNEMONIC_WORD_COUNT} words (found ${words.length}).`
    );
  }

  try {
    const entropy = mnemonicToEntropy(normalized, englishWordlist);
    if (entropy.byteLength !== SHARE_KEY_RAW_BYTES) {
      zeroize(entropy);
      throw new Error('Recovery phrase did not decode to a 256-bit key.');
    }
    return new Uint8Array(entropy);
  } catch (err) {
    if (err instanceof Error && err.message.includes('256-bit')) {
      throw err;
    }
    throw new Error(
      'Invalid 24-word BIP-39 recovery phrase (check spelling, word order, and checksum).'
    );
  }
}

/**
 * Mirrors BackupKeyManager.stringToKey():
 * strictly decodes a 64-character hex string into 32 raw bytes.
 */
export function parseHexKey(rawHex: string): Uint8Array | null {
  const cleaned = rawHex.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(cleaned)) {
    return null;
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 64; i += 2) {
    bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Parses user-supplied key material into a 32-byte Master/Share Key in RAM.
 * Supports:
 * - 24-word BIP-39 Recovery Phrase
 * - 48-char "DVK1-..." Share Key
 * - Optional 64-char hex key
 */
export function parseMasterKeyInput(
  rawInput: string,
  expectedMode?: KeySourceType
): ParsedMasterKey {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please enter a 24-word recovery phrase or DVK1-... share key.');
  }

  if (expectedMode === 'share_key') {
    const shareBytes = parseShareKey(trimmed);
    if (!shareBytes) {
      throw new Error('Invalid share key format. Expected a 48-character DVK1-... key.');
    }
    return { keyBytes: shareBytes, source: 'share_key' };
  }

  if (expectedMode === 'recovery_phrase') {
    return {
      keyBytes: parseRecoveryPhrase(trimmed),
      source: 'recovery_phrase',
    };
  }

  if (expectedMode === 'hex_key') {
    const hexBytes = parseHexKey(trimmed);
    if (!hexBytes) {
      throw new Error('Invalid hex key. Expected exactly 64 hexadecimal characters.');
    }
    return { keyBytes: hexBytes, source: 'hex_key' };
  }

  // Auto-detect input type
  if (isShareKeyCandidate(trimmed)) {
    const shareBytes = parseShareKey(trimmed);
    if (!shareBytes) {
      throw new Error('Invalid share key format. Expected a 48-character DVK1-... key.');
    }
    return { keyBytes: shareBytes, source: 'share_key' };
  }

  const hexBytes = parseHexKey(trimmed);
  if (hexBytes) {
    return { keyBytes: hexBytes, source: 'hex_key' };
  }

  return {
    keyBytes: parseRecoveryPhrase(trimmed),
    source: 'recovery_phrase',
  };
}

/**
 * Mirrors KeyManager.deriveSubKey(masterKey, context):
 * HMAC-SHA256(key = masterKey, message = UTF-8(context)) -> 32 bytes.
 */
export async function deriveSubKey(
  masterKeyBytes: Uint8Array,
  context: string
): Promise<Uint8Array> {
  const keyCopy = toWebCryptoBytes(masterKeyBytes);
  const contextBytes = toWebCryptoBytes(textEncoder.encode(context));
  try {
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      keyCopy,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const mac = await crypto.subtle.sign('HMAC', hmacKey, contextBytes);
    return new Uint8Array(mac);
  } finally {
    zeroize(keyCopy);
  }
}

/**
 * Mirrors KeyManager.deriveLeafKey(branchKey, salt):
 * HMAC-SHA256(key = branchKey, message = salt) -> 32 bytes.
 */
export async function deriveLeafKey(
  branchKeyBytes: Uint8Array,
  salt: Uint8Array
): Promise<Uint8Array> {
  const keyCopy = toWebCryptoBytes(branchKeyBytes);
  const saltCopy = toWebCryptoBytes(salt);
  try {
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      keyCopy,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const mac = await crypto.subtle.sign('HMAC', hmacKey, saltCopy);
    return new Uint8Array(mac);
  } finally {
    zeroize(keyCopy);
  }
}

/**
 * Mirrors KeyManager.deriveTransportKey(masterKey):
 * SHA-256(masterKey) -> 32 bytes.
 */
export async function deriveTransportKey(
  masterKeyBytes: Uint8Array
): Promise<Uint8Array> {
  const keyCopy = toWebCryptoBytes(masterKeyBytes);
  try {
    const digest = await crypto.subtle.digest('SHA-256', keyCopy);
    return new Uint8Array(digest);
  } finally {
    zeroize(keyCopy);
  }
}

/**
 * Mirrors KeyManager.generateVaultId(secretKey):
 * lowercase hex(SHA-256(secretKey)).slice(0, 16).
 */
export async function generateVaultId(
  masterKeyBytes: Uint8Array
): Promise<string> {
  const hashBytes = await deriveTransportKey(masterKeyBytes);
  try {
    let hex = '';
    for (let i = 0; i < 8; i++) {
      hex += hashBytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  } finally {
    zeroize(hashBytes);
  }
}