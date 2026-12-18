// src/ui/app.ts
// Decrypt-only UI controller for DataVault Web Decryptor.
// Connects Obsidian & Gold DOM controls to the isolated decryption Web Worker
// with zero persistent key storage, XSS-safe rendering, and explicit RAM zeroization.

import type { KeySourceType } from '../crypto/keyDerivation';
import type {
  DecryptErrorResponse,
  DecryptPhase,
  DecryptProgressResponse,
  DecryptResultResponse,
  KeyValidatedResponse,
  WorkerRequestMessage,
  WorkerResponseMessage,
} from '../worker/workerTypes';

const HEADER_TINK_4KB = 0x28;
const HEADER_V5_ATOMIC = 0x05;
const HEADER_V6_STREAMING = 0x06;
const HEADER_V3_STREAMING = 0x03;
const HEADER_LEGACY_V2 = 0x02;
const HEADER_LEGACY_V4 = 0x04;

const MAX_SAFE_TEXT_PREVIEW_BYTES = 512 * 1024; // 512 KB
const KEY_VALIDATION_DEBOUNCE_MS = 180;
const DOWNLOAD_URL_REVOKE_DELAY_MS = 1500;

// Strictly non-executable image extensions (explicitly excludes .svg)
const SAFE_IMAGE_MIME_BY_EXT: Record<string, string> = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp',
  gif: 'image/gif',
  bmp: 'image/bmp',
  avif: 'image/avif',
};

const SAFE_TEXT_EXTENSIONS = new Set([
  'txt',
  'md',
  'json',
  'csv',
  'log',
  'ini',
  'yaml',
  'yml',
  'xml',
]);

const MIME_BY_EXTENSION: Record<string, string> = {
  ...SAFE_IMAGE_MIME_BY_EXT,
  pdf: 'application/pdf',
  mp4: 'video/mp4',
  webm: 'video/webm',
  mkv: 'video/x-matroska',
  mov: 'video/quicktime',
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  m4a: 'audio/mp4',
  ogg: 'audio/ogg',
  zip: 'application/zip',
  txt: 'text/plain;charset=utf-8',
  md: 'text/markdown;charset=utf-8',
  json: 'application/json;charset=utf-8',
  csv: 'text/csv;charset=utf-8',
};

interface ActiveDecryptedState {
  result: DecryptResultResponse;
  previewObjectUrl: string | null;
  previewVisible: boolean;
}

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required DOM element: #${id}`);
  }
  return el as T;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex++;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[unitIndex]}`;
}

function formatTimestamp(ms?: number): string {
  if (!ms || !Number.isFinite(ms) || ms <= 0) return 'Not recorded';
  try {
    return new Date(ms).toLocaleString();
  } catch {
    return 'Not recorded';
  }
}

function formatKeySource(source: KeySourceType): string {
  switch (source) {
    case 'recovery_phrase':
      return '24-Word Recovery Phrase';
    case 'share_key':
      return 'DVK1 Share Key';
    case 'hex_key':
      return '64-Char Hex Key';
  }
}

function formatPhase(phase: DecryptPhase): string {
  switch (phase) {
    case 'DERIVING_KEY':
      return 'Deriving keys in RAM...';
    case 'READING':
      return 'Reading local file...';
    case 'DECRYPTING':
      return 'Decrypting & authenticating AEAD tags...';
    case 'FINALIZING':
      return 'Finalizing recovered payload...';
  }
}

function getFileExtension(fileName: string): string {
  const idx = fileName.lastIndexOf('.');
  if (idx <= 0 || idx === fileName.length - 1) return '';
  return fileName.slice(idx + 1).toLowerCase();
}

function resolveMimeType(fileName: string): string {
  const ext = getFileExtension(fileName);
  return MIME_BY_EXTENSION[ext] ?? 'application/octet-stream';
}

function getPreviewKind(
  fileName: string,
  byteLength: number
): 'image' | 'text' | null {
  const ext = getFileExtension(fileName);
  if (ext in SAFE_IMAGE_MIME_BY_EXT) {
    return 'image';
  }
  if (SAFE_TEXT_EXTENSIONS.has(ext) && byteLength <= MAX_SAFE_TEXT_PREVIEW_BYTES) {
    return 'text';
  }
  return null;
}

function createRequestId(prefix: string): string {
  const rand = Array.from(crypto.getRandomValues(new Uint8Array(6)))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${prefix}_${Date.now()}_${rand}`;
}

function createDecryptWorker(): Worker {
  return new Worker(new URL('../worker/decryptWorker.ts', import.meta.url), {
    type: 'module',
  });
}

function zeroizeBuffers(buffers: ArrayBuffer[]): void {
  for (const buf of buffers) {
    if (buf.byteLength > 0) {
      new Uint8Array(buf).fill(0);
    }
  }
}

function initApp(): void {
  // DOM references
  const securityContextWarning = getEl<HTMLDivElement>('security-context-warning');
  const btnWipeHeader = getEl<HTMLButtonElement>('btn-wipe-header');

  const dropzone = getEl<HTMLDivElement>('dropzone');
  const fileInput = getEl<HTMLInputElement>('file-input');
  const dropzoneEmpty = getEl<HTMLDivElement>('dropzone-empty');
  const fileSelectedCard = getEl<HTMLDivElement>('file-selected-card');
  const fileSelectedName = getEl<HTMLSpanElement>('file-selected-name');
  const fileSelectedMeta = getEl<HTMLSpanElement>('file-selected-meta');
  const fileFormatBadge = getEl<HTMLSpanElement>('file-format-badge');
  const btnClearFile = getEl<HTMLButtonElement>('btn-clear-file');

  const modeTabs = Array.from(
    document.querySelectorAll<HTMLButtonElement>('#mode-tabs .segmented-tab')
  );
  const keyLabel = getEl<HTMLLabelElement>('key-label');
  const keyInputSingle = getEl<HTMLInputElement>('key-input-single');
  const keyInputPhrase = getEl<HTMLTextAreaElement>('key-input-phrase');
  const btnPasteKey = getEl<HTMLButtonElement>('btn-paste-key');
  const btnToggleKeyVisibility = getEl<HTMLButtonElement>('btn-toggle-key-visibility');
  const btnClearKey = getEl<HTMLButtonElement>('btn-clear-key');
  const keyStatusText = getEl<HTMLSpanElement>('key-status-text');
  const keyVaultIdBadge = getEl<HTMLSpanElement>('key-vault-id-badge');

  const btnDecrypt = getEl<HTMLButtonElement>('btn-decrypt');
  const btnCancelDecrypt = getEl<HTMLButtonElement>('btn-cancel-decrypt');

  const progressSection = getEl<HTMLDivElement>('progress-section');
  const progressPhaseLabel = getEl<HTMLSpanElement>('progress-phase-label');
  const progressPercentLabel = getEl<HTMLSpanElement>('progress-percent-label');
  const progressBarFill = getEl<HTMLDivElement>('progress-bar-fill');

  const errorBanner = getEl<HTMLDivElement>('error-banner');
  const errorBannerTitle = getEl<HTMLDivElement>('error-banner-title');
  const errorBannerMessage = getEl<HTMLParagraphElement>('error-banner-message');

  const resultSection = getEl<HTMLElement>('result-section');
  const resultFilename = getEl<HTMLParagraphElement>('result-filename');
  const resultBadgeContainer = getEl<HTMLSpanElement>('result-badge-container');
  const resultBadgeFormat = getEl<HTMLSpanElement>('result-badge-format');
  const resultMetaSize = getEl<HTMLElement>('result-meta-size');
  const resultMetaPath = getEl<HTMLElement>('result-meta-path');
  const resultMetaTimestamp = getEl<HTMLElement>('result-meta-timestamp');
  const resultMetaVaultId = getEl<HTMLElement>('result-meta-vault-id');
  const resultMetaKeySource = getEl<HTMLElement>('result-meta-key-source');
  const resultMetaElapsed = getEl<HTMLElement>('result-meta-elapsed');

  const btnDownloadDecrypted = getEl<HTMLButtonElement>('btn-download-decrypted');
  const btnPreviewToggle = getEl<HTMLButtonElement>('btn-preview-toggle');
  const btnWipeResult = getEl<HTMLButtonElement>('btn-wipe-result');
  const previewContainer = getEl<HTMLDivElement>('preview-container');
  const previewImage = getEl<HTMLImageElement>('preview-image');
  const previewText = getEl<HTMLPreElement>('preview-text');
  const liveRegion = getEl<HTMLDivElement>('status-live-region');

  // Application state (strictly volatile RAM)
  const webCryptoAvailable =
    typeof window.crypto !== 'undefined' &&
    typeof window.crypto.subtle !== 'undefined';

  if (!webCryptoAvailable) {
    securityContextWarning.classList.remove('hidden');
  }

  let worker: Worker = createDecryptWorker();
  let selectedFile: File | null = null;
  let keyMode: KeySourceType = 'recovery_phrase';
  let keyVisible = false;
  let isKeyValid = false;
  let isDecrypting = false;
  let activeDecryptRequestId: string | null = null;
  let latestValidationRequestId: string | null = null;
  let validationTimer: number | null = null;
  let decryptedState: ActiveDecryptedState | null = null;

  function announce(message: string): void {
    liveRegion.textContent = message;
  }

  function getActiveKeyInputElement(): HTMLInputElement | HTMLTextAreaElement {
    return keyMode === 'recovery_phrase' && keyVisible
      ? keyInputPhrase
      : keyInputSingle;
  }

  function getCurrentKeyText(): string {
    return getActiveKeyInputElement().value;
  }

  function setCurrentKeyText(value: string): void {
    keyInputSingle.value = value;
    keyInputPhrase.value = value;
  }

  function postToWorker(message: WorkerRequestMessage): void {
    worker.postMessage(message);
  }

  function hideError(): void {
    errorBanner.classList.add('hidden');
    errorBannerMessage.textContent = '';
  }

  function showError(title: string, message: string): void {
    errorBannerTitle.textContent = title;
    errorBannerMessage.textContent = message;
    errorBanner.classList.remove('hidden');
    announce(`${title}: ${message}`);
  }

  function clearDecryptedResult(): void {
    if (decryptedState) {
      if (decryptedState.previewObjectUrl) {
        URL.revokeObjectURL(decryptedState.previewObjectUrl);
        decryptedState.previewObjectUrl = null;
      }
      zeroizeBuffers(decryptedState.result.plaintextBuffers);
      decryptedState = null;
    }

    previewImage.removeAttribute('src');
    previewImage.classList.add('hidden');
    previewText.textContent = '';
    previewText.classList.add('hidden');
    previewContainer.classList.add('hidden');
    btnPreviewToggle.classList.add('hidden');
    btnPreviewToggle.textContent = 'Preview Safely';
    resultSection.classList.add('hidden');
  }

  function updateDecryptButtonState(): void {
    btnDecrypt.disabled =
      !webCryptoAvailable || isDecrypting || !selectedFile || !isKeyValid;
  }

  function setDecryptingState(running: boolean): void {
    isDecrypting = running;
    btnCancelDecrypt.classList.toggle('hidden', !running);
    progressSection.classList.toggle('hidden', !running);
    if (!running) {
      progressBarFill.style.width = '0%';
      progressPercentLabel.textContent = '0%';
      progressPhaseLabel.textContent = 'Preparing...';
    }
    updateDecryptButtonState();
  }

  function updateKeyInputPresentation(): void {
    const currentValue = getCurrentKeyText();
    const useMultiline = keyMode === 'recovery_phrase' && keyVisible;

    keyInputSingle.classList.toggle('hidden', useMultiline);
    keyInputPhrase.classList.toggle('hidden', !useMultiline);

    if (!useMultiline) {
      keyInputSingle.type = keyVisible ? 'text' : 'password';
    }

    setCurrentKeyText(currentValue);

    const placeholder =
      keyMode === 'recovery_phrase'
        ? 'Enter all 24 recovery words separated by spaces...'
        : keyMode === 'share_key'
          ? 'Paste 48-character DVK1-... share key'
          : 'Paste 64-character hexadecimal master key';

    keyInputSingle.placeholder = placeholder;
    keyInputPhrase.placeholder = placeholder;

    keyLabel.textContent =
      keyMode === 'recovery_phrase'
        ? '24-Word BIP-39 Recovery Phrase'
        : keyMode === 'share_key'
          ? 'DataVault Share Key (DVK1-...)'
          : 'Raw 256-Bit Hex Key';

    keyLabel.htmlFor = useMultiline ? 'key-input-phrase' : 'key-input-single';
    btnToggleKeyVisibility.textContent = keyVisible ? 'Hide' : 'Show';

    for (const tab of modeTabs) {
      const active = tab.dataset.mode === keyMode;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    }
  }

  function setKeyValidationVisual(
    state: 'idle' | 'valid' | 'invalid',
    message: string,
    vaultId?: string
  ): void {
    isKeyValid = state === 'valid';

    keyInputSingle.classList.toggle('is-valid', state === 'valid');
    keyInputSingle.classList.toggle('is-invalid', state === 'invalid');
    keyInputPhrase.classList.toggle('is-valid', state === 'valid');
    keyInputPhrase.classList.toggle('is-invalid', state === 'invalid');

    keyStatusText.textContent = message;
    keyStatusText.classList.toggle('is-valid', state === 'valid');
    keyStatusText.classList.toggle('is-invalid', state === 'invalid');

    if (state === 'valid' && vaultId) {
      keyVaultIdBadge.textContent = `Vault ID: ${vaultId}`;
      keyVaultIdBadge.classList.remove('hidden');
    } else {
      keyVaultIdBadge.textContent = '';
      keyVaultIdBadge.classList.add('hidden');
    }

    updateDecryptButtonState();
  }

  function scheduleKeyValidation(): void {
    if (validationTimer !== null) {
      window.clearTimeout(validationTimer);
      validationTimer = null;
    }

    const raw = getCurrentKeyText().trim();
    if (!raw) {
      latestValidationRequestId = null;
      setKeyValidationVisual(
        'idle',
        'Never enter your recovery phrase on an untrusted or lookalike website.'
      );
      return;
    }

    // Immediate local word-count hint while debouncing checksum verification
    if (keyMode === 'recovery_phrase') {
      const count = raw.split(/\s+/).filter(Boolean).length;
      if (count !== 24) {
        latestValidationRequestId = null;
        setKeyValidationVisual(
          'invalid',
          `Enter 24 words (${count} / 24 entered).`
        );
        return;
      }
    }

    validationTimer = window.setTimeout(() => {
      validationTimer = null;
      const reqId = createRequestId('val');
      latestValidationRequestId = reqId;
      postToWorker({
        type: 'VALIDATE_KEY',
        requestId: reqId,
        keyInput: raw,
        expectedMode: keyMode,
      });
    }, KEY_VALIDATION_DEBOUNCE_MS);
  }

  async function inspectFileHeaderBadge(file: File): Promise<string> {
    if (file.size === 0) return 'Empty File';
    try {
      const headerBuf = await file.slice(0, 1).arrayBuffer();
      const firstByte = new Uint8Array(headerBuf)[0];
      switch (firstByte) {
        case HEADER_TINK_4KB:
          return '.vlt Container (Tink)';
        case HEADER_V5_ATOMIC:
          return '.dat V5 Atomic';
        case HEADER_V6_STREAMING:
          return '.dat V6 Streaming';
        case HEADER_V3_STREAMING:
          return '.dat V3 Streaming';
        case HEADER_LEGACY_V2:
        case HEADER_LEGACY_V4:
          return 'Legacy Password Format';
        default:
          return 'Unrecognized Header';
      }
    } catch {
      return 'Encrypted File';
    }
  }

  async function selectFile(file: File): Promise<void> {
    hideError();
    clearDecryptedResult();
    selectedFile = file;

    fileSelectedName.textContent = file.name;
    fileSelectedMeta.textContent = `${formatBytes(file.size)} · Local file handle`;
    fileFormatBadge.textContent = 'Inspecting...';
    fileFormatBadge.className = 'format-badge';

    dropzoneEmpty.classList.add('hidden');
    fileSelectedCard.classList.remove('hidden');
    dropzone.classList.add('has-file');
    updateDecryptButtonState();

    const badgeText = await inspectFileHeaderBadge(file);
    if (selectedFile !== file) return;

    fileFormatBadge.textContent = badgeText;
    if (
      badgeText.includes('Tink') ||
      badgeText.includes('V5') ||
      badgeText.includes('V6') ||
      badgeText.includes('V3')
    ) {
      fileFormatBadge.classList.add('format-badge-gold');
    }
  }

  function clearSelectedFile(): void {
    selectedFile = null;
    fileInput.value = '';
    fileSelectedName.textContent = '';
    fileSelectedMeta.textContent = '';
    fileFormatBadge.textContent = '';
    dropzoneEmpty.classList.remove('hidden');
    fileSelectedCard.classList.add('hidden');
    dropzone.classList.remove('has-file');
    updateDecryptButtonState();
  }

  function handleKeyValidated(msg: KeyValidatedResponse): void {
    if (msg.requestId !== latestValidationRequestId) {
      return;
    }

    if (msg.valid) {
      const label =
        msg.source === 'share_key'
          ? 'Valid 256-bit DataVault share key.'
          : msg.source === 'hex_key'
            ? 'Valid 256-bit hex master key.'
            : 'Valid 24-word BIP-39 recovery phrase (checksum verified).';
      setKeyValidationVisual('valid', label, msg.vaultId);
    } else {
      setKeyValidationVisual('invalid', msg.error || 'Invalid key input.');
    }
  }

  function handleProgress(msg: DecryptProgressResponse): void {
    if (msg.requestId !== activeDecryptRequestId) {
      return;
    }
    progressPhaseLabel.textContent = formatPhase(msg.phase);
    progressPercentLabel.textContent = `${msg.percent}%`;
    progressBarFill.style.width = `${msg.percent}%`;
  }

  function handleDecryptResult(msg: DecryptResultResponse): void {
    if (msg.requestId !== activeDecryptRequestId) {
      zeroizeBuffers(msg.plaintextBuffers);
      return;
    }

    activeDecryptRequestId = null;
    setDecryptingState(false);
    hideError();
    clearDecryptedResult();

    decryptedState = {
      result: msg,
      previewObjectUrl: null,
      previewVisible: false,
    };

    resultFilename.textContent = msg.fileName;
    resultBadgeContainer.textContent =
      msg.containerType === 'VLT' ? '.vlt Container' : '.dat File';
    resultBadgeFormat.textContent = msg.innerDatFormat.replace('_', ' ');

    resultMetaSize.textContent = formatBytes(msg.plaintextByteLength);
    resultMetaPath.textContent = msg.relativePath ? msg.relativePath : 'Vault Root';
    resultMetaTimestamp.textContent = formatTimestamp(msg.timestamp);
    resultMetaVaultId.textContent = msg.vaultId;
    resultMetaKeySource.textContent = formatKeySource(msg.keySource);
    resultMetaElapsed.textContent =
      msg.elapsedMs >= 1000
        ? `${(msg.elapsedMs / 1000).toFixed(2)} s`
        : `${msg.elapsedMs} ms`;

    const previewKind = getPreviewKind(msg.fileName, msg.plaintextByteLength);
    btnPreviewToggle.classList.toggle('hidden', previewKind === null);
    btnPreviewToggle.textContent = 'Preview Safely';

    resultSection.classList.remove('hidden');
    resultSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    announce(`Decryption succeeded for ${msg.fileName}`);
  }

  function handleDecryptError(msg: DecryptErrorResponse): void {
    if (msg.requestId !== activeDecryptRequestId) {
      return;
    }

    activeDecryptRequestId = null;
    setDecryptingState(false);

    if (msg.code === 'CANCELLED') {
      announce(msg.message);
      return;
    }

    const titleMap: Record<DecryptErrorResponse['code'], string> = {
      INVALID_KEY: 'Invalid Key Format',
      AUTH_FAILED: 'Authentication Failed',
      UNSUPPORTED_FORMAT: 'Unsupported Format',
      CORRUPTED_FILE: 'Invalid or Corrupted File',
      CANCELLED: 'Cancelled',
      BUSY: 'Decryption Busy',
      WEBCRYPTO_UNAVAILABLE: 'WebCrypto Unavailable',
      UNKNOWN: 'Decryption Failed',
    };

    showError(titleMap[msg.code], msg.message);
  }

  function bindWorkerListeners(targetWorker: Worker): void {
    targetWorker.onmessage = (event: MessageEvent<WorkerResponseMessage>) => {
      const msg = event.data;
      if (!msg || typeof msg !== 'object') return;

      switch (msg.type) {
        case 'KEY_VALIDATED':
          handleKeyValidated(msg);
          break;
        case 'PROGRESS':
          handleProgress(msg);
          break;
        case 'RESULT':
          handleDecryptResult(msg);
          break;
        case 'ERROR':
          handleDecryptError(msg);
          break;
        case 'WIPED':
          break;
      }
    };

    targetWorker.onerror = () => {
      activeDecryptRequestId = null;
      setDecryptingState(false);
      showError(
        'Worker Error',
        'The decryption worker encountered an unexpected error and has been reset.'
      );
      respawnWorker();
    };
  }

  function respawnWorker(): void {
    worker.terminate();
    worker = createDecryptWorker();
    bindWorkerListeners(worker);
  }

  function wipeMemoryAndReset(): void {
    if (validationTimer !== null) {
      window.clearTimeout(validationTimer);
      validationTimer = null;
    }

    activeDecryptRequestId = null;
    latestValidationRequestId = null;

    // Terminate and respawn worker to guarantee immediate heap reclamation
    respawnWorker();

    clearDecryptedResult();
    clearSelectedFile();
    setCurrentKeyText('');
    keyVisible = false;
    updateKeyInputPresentation();
    setKeyValidationVisual(
      'idle',
      'Memory wiped. Never enter your recovery phrase on an untrusted or lookalike website.'
    );
    setDecryptingState(false);
    hideError();
    announce('All keys, buffers, and decrypted payloads have been wiped from memory.');
  }

  function triggerDownload(): void {
    if (!decryptedState) return;
    const { result } = decryptedState;
    const mimeType = resolveMimeType(result.fileName);
    const blob = new Blob(result.plaintextBuffers, { type: mimeType });
    const url = URL.createObjectURL(blob);

    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = result.fileName;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);

    window.setTimeout(() => {
      URL.revokeObjectURL(url);
    }, DOWNLOAD_URL_REVOKE_DELAY_MS);
  }

  function toggleSafePreview(): void {
    if (!decryptedState) return;
    const { result } = decryptedState;
    const kind = getPreviewKind(result.fileName, result.plaintextByteLength);
    if (!kind) return;

    if (decryptedState.previewVisible) {
      if (decryptedState.previewObjectUrl) {
        URL.revokeObjectURL(decryptedState.previewObjectUrl);
        decryptedState.previewObjectUrl = null;
      }
      previewImage.removeAttribute('src');
      previewImage.classList.add('hidden');
      previewText.textContent = '';
      previewText.classList.add('hidden');
      previewContainer.classList.add('hidden');
      decryptedState.previewVisible = false;
      btnPreviewToggle.textContent = 'Preview Safely';
      return;
    }

    if (kind === 'image') {
      const ext = getFileExtension(result.fileName);
      const mimeType = SAFE_IMAGE_MIME_BY_EXT[ext] ?? 'application/octet-stream';
      const blob = new Blob(result.plaintextBuffers, { type: mimeType });
      const url = URL.createObjectURL(blob);
      decryptedState.previewObjectUrl = url;
      previewImage.src = url;
      previewImage.classList.remove('hidden');
      previewText.classList.add('hidden');
    } else {
      const decoder = new TextDecoder('utf-8', { fatal: false });
      const pieces = result.plaintextBuffers.map((buf) =>
        decoder.decode(new Uint8Array(buf), { stream: true })
      );
      pieces.push(decoder.decode());
      previewText.textContent = pieces.join('');
      previewText.classList.remove('hidden');
      previewImage.classList.add('hidden');
    }

    previewContainer.classList.remove('hidden');
    decryptedState.previewVisible = true;
    btnPreviewToggle.textContent = 'Hide Preview';
  }

  // Bind initial worker listeners
  bindWorkerListeners(worker);
  updateKeyInputPresentation();

  // Dropzone events
  fileInput.addEventListener('click', (event) => {
    event.stopPropagation();
  });

  dropzone.addEventListener('click', (event) => {
    const target = event.target as HTMLElement;
    if (target === fileInput || target.closest('#btn-clear-file')) return;
    fileInput.click();
  });

  dropzone.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      fileInput.click();
    }
  });

  dropzone.addEventListener('dragover', (event) => {
    event.preventDefault();
    dropzone.classList.add('is-dragover');
  });

  dropzone.addEventListener('dragleave', () => {
    dropzone.classList.remove('is-dragover');
  });

  dropzone.addEventListener('drop', (event) => {
    event.preventDefault();
    dropzone.classList.remove('is-dragover');
    const droppedFile = event.dataTransfer?.files?.[0];
    if (droppedFile) {
      void selectFile(droppedFile);
    }
  });

  fileInput.addEventListener('change', () => {
    const pickedFile = fileInput.files?.[0];
    if (pickedFile) {
      void selectFile(pickedFile);
    }
  });

  btnClearFile.addEventListener('click', (event) => {
    event.stopPropagation();
    hideError();
    clearDecryptedResult();
    clearSelectedFile();
  });

  // Mode tab switching
  for (const tab of modeTabs) {
    tab.addEventListener('click', () => {
      const nextMode = tab.dataset.mode as KeySourceType | undefined;
      if (!nextMode || nextMode === keyMode) return;
      const value = getCurrentKeyText();
      keyMode = nextMode;
      updateKeyInputPresentation();
      setCurrentKeyText(value);
      scheduleKeyValidation();
    });
  }

  // Key input events
  const onKeyInputChanged = (event: Event): void => {
    const target = event.target as HTMLInputElement | HTMLTextAreaElement;
    setCurrentKeyText(target.value);
    hideError();
    scheduleKeyValidation();
  };

  keyInputSingle.addEventListener('input', onKeyInputChanged);
  keyInputPhrase.addEventListener('input', onKeyInputChanged);

  btnToggleKeyVisibility.addEventListener('click', () => {
    const value = getCurrentKeyText();
    keyVisible = !keyVisible;
    updateKeyInputPresentation();
    setCurrentKeyText(value);
    getActiveKeyInputElement().focus();
  });

  btnPasteKey.addEventListener('click', async () => {
    if (!navigator.clipboard?.readText) {
      showError(
        'Clipboard Unavailable',
        'Direct clipboard paste is blocked by this browser. Use Ctrl+V / Cmd+V inside the key field.'
      );
      return;
    }

    try {
      const clipText = await navigator.clipboard.readText();
      if (!clipText.trim()) {
        showError('Clipboard Empty', 'No text was found on your clipboard.');
        return;
      }
      hideError();
      setCurrentKeyText(clipText.trim());
      scheduleKeyValidation();
    } catch {
      showError(
        'Clipboard Permission Denied',
        'Browser blocked clipboard access. Paste directly into the key input with Ctrl+V / Cmd+V.'
      );
    }
  });

  btnClearKey.addEventListener('click', () => {
    setCurrentKeyText('');
    hideError();
    scheduleKeyValidation();
    getActiveKeyInputElement().focus();
  });

  // Decrypt & Cancel
  btnDecrypt.addEventListener('click', () => {
    if (!selectedFile || !isKeyValid || isDecrypting) return;
    hideError();
    clearDecryptedResult();

    const reqId = createRequestId('dec');
    activeDecryptRequestId = reqId;
    setDecryptingState(true);

    postToWorker({
      type: 'DECRYPT_FILE',
      requestId: reqId,
      file: selectedFile,
      keyInput: getCurrentKeyText(),
      expectedMode: keyMode,
    });
  });

  btnCancelDecrypt.addEventListener('click', () => {
    if (!activeDecryptRequestId) return;
    postToWorker({
      type: 'CANCEL',
      requestId: activeDecryptRequestId,
    });
  });

  // Result actions & Wipe controls
  btnDownloadDecrypted.addEventListener('click', triggerDownload);
  btnPreviewToggle.addEventListener('click', toggleSafePreview);
  btnWipeHeader.addEventListener('click', wipeMemoryAndReset);
  btnWipeResult.addEventListener('click', wipeMemoryAndReset);

  // Automatic RAM cleanup when leaving or closing the tab
  window.addEventListener('pagehide', () => {
    clearDecryptedResult();
    setCurrentKeyText('');
    worker.terminate();
  });
}

document.addEventListener('DOMContentLoaded', initApp);